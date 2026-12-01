# PE 加壳导入特征的证据分析：UPX 导入转换与还原实现

> 任务：分析 UPX 对 PE 导入表的转换与还原实现，判定「加壳后静态导入特征 / 解压存根所需导入 / 原程序实际调用」三者之间的证据关系，并评估还原后归因信息的可用性与检测规则的误报、漏报风险。
>
> 分析对象：本工作区源码 **UPX 5.3.2-git-733a65dfbb2f**（`src/`，分支 `task/670`，工作区初始干净），实验使用由该源码在 `build/release/upx` 自行构建的 UPX。
> 配套实验目录：`pe-evidence/`（样本、脚本、解析日志、中间转储与反汇编，见附录 A）。
> 日期：2026-12-01。

---

## 0. 结论速览

1. **加壳文件上可见的导入表不是原程序导入表的等价快照，而是 UPX 重新构造的一张「最小合法导入表」。** 它由三部分组成（`src/pefile.cpp:1009-1015, 1142-1168`）：
   - 存根自身调用的 4 个 KERNEL32 函数：`LoadLibraryA`、`GetProcAddress`、`VirtualProtect`，以及 EXE 才有的 `ExitProcess`（DLL 不含 `ExitProcess`）；
   - 原程序从 KERNEL32 **按序数导入**的全部序数（特殊保留，原因见 §3.1）；
   - 原程序涉及的**每一个其他 DLL 只保留 1 个代表函数**：纯按名导入时取名字最短的那个（并列取表序最前者），含序数或纯序数时取最后一个序数。
   实测：受控样本 22 个导入项 / 6 个 DLL → 加壳后仅 **10 个可见项 / 6 个 DLL**（DLL 样本 9 项）；zig+mingw 编译的真实程序 60 项 / 12 个 DLL → 加壳后仅 **15 项 / 12 个 DLL**。**但全部 6/12 个原始 DLL 名仍出现在加壳导入表中。**

2. **存根运行时真正调用的导入，只是这张最小表中 KERNEL32 thunk 的一个子集**，且可由反汇编逐一对上（§3.1 表 1）。每个外来 DLL 的那个「代表函数」thunk 由 Windows 加载器在进程启动时解析，但 UPX 存根代码并不引用它们；它们是 UPX 用 `ImportLinker` 把原始 DLL 名字符串嵌入一张合法导入表时的**结构性副产物**。

3. **原程序的函数级导入与调用关系被完整序列化进压缩载荷的「预处理导入流」（`oimport`，实验转储 `x0.imp` 仅 309 字节），由存根在解压后逐条 `LoadLibraryA`/`GetProcAddress` 重建原 IAT**；`upx -d` 走同一套数据结构在主机端还原。5 组「原始 ↔ 脱壳」样本的语义导入集合**全部逐一对等（22/22、22/22、22/22、60/60、60/60）**；`--exact`（格式版本 14）脱壳产物与原文件 **sha256 完全一致**。

4. **因此证据等级是分层的**：加壳静态导入特征能高置信证明「这是标准 UPX 加壳、版本/架构/选项」，并粗粒度给出「原程序依赖哪些 DLL」；但**不能把表中某个代表函数（如 `recv`、`free`、`SetTimer`）当作原程序的行为证据**——该代表由名字长度/表序规则机械选取，与调用频率、行为语义无关。函数级归因必须依赖还原（`upx -d`、沙箱模拟或内存脱壳）。

5. **还原后的差异绝大多数是 UPX 的确定性结构归一化**（描述符排序、`OFT=0`、ILT 不重建、IAT/BOUND 目录清零、重定位目录随 `--strip-relocs` 处理、校验和清零、节名改为 `UPX0/1/2`、入口移到存根、证书目录移除），良性与恶意样本都会发生，**这些差异本身不足以证明行为变化或篡改**。真正超出标准 UPX 的异常有独立判据（§5.2）。

6. **检测风险**：以「存根四件套 + UPX 标记」为规则的检出对「UPX 壳」高精度、对「恶意」低精度，且在大量合法 UPX 软件上产生误报；以加壳导入向量做聚类会把不同家族聚到一起（向量主要反映 UPX 版本/选项/架构与长度选择 token）。函数级 API 规则直接用于加壳文件会系统性漏报（原函数名在压缩流中）；定制/修改版 UPX 抹除节名与 `UPX!` 魔数后，纯静态规则漏报进一步升高。建议的规则分层与缓解见 §6。

---

## 1. 分析范围与方法

### 1.1 源码链路（本报告的事实基础）

UPX 的 PE 支持在 `src/pefile.cpp`（`PeFile`/`PeFile32`/`PeFile64`）与架构子类 `src/p_w32pe_i386.cpp`、`src/p_w64pe_amd64.cpp` 中；导入表构造器是内嵌类 `PeFile::ImportLinker`（`src/pefile.cpp:773-1003`，复用通用链接器 `src/linker.cpp`）；运行时还原例程是汇编存根 `src/stub/src/i386-win32.pe.S` 与 `src/stub/src/amd64-win64.pe.S`。

UPX 5.3.2 有两代 PE 容器格式（`src/pefile.h:47-48`）：

```cpp
static constexpr int pe_version = 13;        // 默认传统格式：重写/归一化 PE 结构
static constexpr int pe_exact_version = 14;   // --exact：保留原始间隙与头部，支持字节级还原
```

`upx --fileinfo` 对默认加壳样本报告 `compressed by UPX 13`，对 `--exact` 样本报告 `compressed by UPX 14`，与源码一致。

### 1.2 实证方法

为避免「只读代码」的主观性，在工作区内 `pe-evidence/` 建立了可控实验（不使用容器；未在本机运行 Windows 程序——宿主为 Linux，无 Wine）：

- **受控夹具**：用自写的纯标准库 Python 工具 `pe-evidence/scripts/pe_lab.py` 精确构造 PE32/PE32+/PE32-DLL，导入集刻意覆盖全部分支：多 DLL、按名/按序数、名序长短差异、名+序数混合、单导入 DLL、kernel32 序数；并在 `.text` 中发射真实的 `call [IAT 槽]` 指令与对应基址重定位。
- **真实编译器样本**：用工作区内安装的 Zig 0.17.1（`zig cc -target x86-windows-gnu / x86_64-windows-gnu`，自带 mingw 头与运行库）编译 `pe-evidence/real/real_app.c`，得到含 12 个 DLL（含 7 个 `api-ms-win-crt-*` API 集）、60 个导入、带 ASLR（`DllCharacteristics=0x8140/0x8160`）、异常表/TLS/调试目录的真实 PE。
- 用自建 `build/release/upx` 完成打包（默认、`--exact`、`--strip-relocs=0`）、`upx -t` 自测、`upx -d` 还原；用自研 PE 解析器与 `objdump -p/-d` 双向核对；用临时插桩（开启源码中 4 处被注释的 `OutputFile::dump`，取证后已 `git checkout` 还原并重新构建）导出中间数据 `dumps/x0.imp`（预处理导入流）与 `dumps/x1.imp`（最终加壳导入表 blob），并用 `scripts/annotate_imp.py`、`scripts/compare_imports.py` 解码与集合比对。

所有 `upx -t` 对 6 个加壳样本均 `TEST OK`。

---

## 2. UPX 导入转换的实现：打包侧

### 2.1 原始导入表的解析与预处理（pass 1）

入口是模板函数 `PeFile::processImports0<LEXX>`（`src/pefile.cpp:1029-1259`，PE32 以 `LE32`+序数掩码 `1<<31` 调用，PE64 以 `LE64`+`1<<63` 调用，见 `src/pefile.cpp:3529-3531, 3591-3593`）。

它做四件事：

1. **遍历原始 `IMAGE_IMPORT_DESCRIPTOR` 数组**（目录项 `PEDIR_IMPORT=1` 的 RVA/大小），以 `im->oft ? im->oft : im->iat` 作为 thunk 数组（ILT 优先，否则 IAT），逐个 thunk 区分按名（thunk 指向 `IMAGE_IMPORT_BY_NAME`，名字在 `thunk+2`）与按序数（`thunk & ord_mask`），并做越界与合法性检查（`src/pefile.cpp:1110-1128`）。DLL 数上限 4096（`pefile.cpp:1048-1049`）；EFI 镜像不支持导入（`pefile.cpp:1030-1034`）。
2. **为每个原始 DLL 选取一个「代表」**：
   - `shname`：所有按名导入中 **`strlen` 最短**的名字（严格 `<`，并列保留先遍历到者，`pefile.cpp:1124-1125`）；
   - `ordinal`：该 DLL 遇到的**最后一个**序数（每次序数 thunk 覆盖，`pefile.cpp:1116-1118`）；只要含任意序数，`ordinal != 0`。
3. **把原始导入序列序列化为紧凑的预处理流 `oimport`**（即运行时存根读取的 `compressed_imports`，追加在解压镜像尾部、随主载荷一起压缩）。每条 DLL 记录为（`pefile.cpp:1173-1216`）：

   ```
   u32  dll_name_offset_in_oimpdlls   ; ImportLinker 中 DLL 名字节串在新表 blob 内的偏移
   u32  original_IAT_RVA_minus_rvamin ; 原程序 FirstThunk 的 RVA（减去首节 RVA），即重建目标槽
   对每个原始导入（保持原始 thunk 顺序）：
     0x01 + NUL 结尾函数名                  ; 按名导入（不含 2 字节 hint）
     0xff + u16 ordinal                     ; 普通序数导入
     0xfe + u32 oimpdlls 内 kernel32 序数 thunk 偏移 ; 仅 kernel32 序数（直接复用加载器已解析的槽）
   u8 0x00                                  ; 本 DLL 记录结束分隔
   u32 0x00000000                           ; 流结束
   ```

   实验转储 `pe-evidence/dumps/x0.imp`（309 字节）被 `scripts/annotate_imp.py` 完整解码，例如 KERNEL32 记录（`runs/x0-annotated.txt`）：

   ```
   DLL#0  dll_name_ptr u32=0x000000d9 -> x1+0x0d9 = 'KERNEL32.DLL'
          original IAT destination -> RVA 0x00002168（与原始 KERNEL32 FirstThunk 完全一致）
          [0] TAG=0x01 NAME 'CreateFileA'   [1] 'WriteFile' [2] 'CloseHandle' [3] 'GetTickCount'
          [4] TAG=0xfe K32ORD thunk_ref=0x000000a0 -> x1+0x0a0 slot=0x80000007
   ```

   注意 **`oimport` 完整保留了原程序的全部函数名与原始顺序、原始 IAT 目标 RVA**——这是还原能力的数据源。
4. **清除原始导入区**（非 exact 模式）：当名字/描述符/IAT 区间可合并为单一连续区间时，用填充值清空原始描述符、ILT、IAT 与名字区（`pefile.cpp:1242-1249`）；若名字区不连续则只把描述符改写为指向保留的 DLL 名并告警 `can't remove unneeded imports`（`pefile.cpp:1225-1241`）。`--exact` 模式下这些清除全部跳过（各处 `if (!opt->exact)` 守卫），原始结构随镜像原样保留。

### 2.2 用 ImportLinker 构造新的最小导入表（pass 1.5 + pass 2）

`ImportLinker` 是一个「用特殊节名编码 + 重定位」的迷你链接器（类注释见 `pefile.cpp:760-771`）。每次 `add_import(dll, proc/ordinal)`（`pefile.cpp:839-879`）都会在其输出 blob 中生成标准 PE 导入表所需的全部构件：

- 一个 20 字节 `IMAGE_IMPORT_DESCRIPTOR`（数据初值全 0，随后用重定位填 `Name` 与 `FirstThunk` RVA；**`OriginalFirstThunk` 字段保持 0**）；
- 一个 thunk 槽（PE32 为 4 字节、PE64 为 8 字节）：按名时重定位到 2 字节 hint+名字记录；按序数时写入 `ordinal | (1<<(thunk_bits-1))`（PE32 `0x80000000|ord`，PE64 `0x8000000000000000|ord`）；
- DLL 名字符串、`IMAGE_IMPORT_BY_NAME`（hint=0 + 名字 + NUL）、每 DLL 末尾的全 0 终止 thunk，以及一个全 0 的空描述符 `Dzero` 作为目录终止。

节名用「类型前缀字节 + 十六进制半字节编码」构造（`pefile.cpp:786-819`），`build()` 按节名字典序排序后顺序拼接（`pefile.cpp:934-954`），使输出天然是布局正确的导入目录；`relocate_import(myimport)` 把整个节链重定基到导入表在加壳镜像中的 RVA 并施加重定位（`pefile.cpp:956-962`、`src/linker.cpp:475-521`）。

新表的**内容集合**由 `processImports0` 决定（`pefile.cpp:1142-1168`）：

```cpp
ilinker = new ImportLinker(sizeof(LEXX));
addStubImports();                       // KERNEL32: LoadLibraryA/GetProcAddress [+ExitProcess] /VirtualProtect
for (每个原始 DLL) {
    if (idlls[ic]->isk32) {
        // 注释原文：for kernel32.dll we need to put all the imported
        // ordinals into the output import table, as on some versions of
        // windows GetProcAddress does not resolve them
        if (strcasecmp(name, "kernel32.dll")) continue;   // kernel32 的【按名】导入不进新表
        if (idlls[ic]->ordinal)
            for (所有序数 thunk) ilinker->add_import("KERNEL32.DLL", ordinal);
    } else if (!ilinker->hasDll(name)) {
        if (shname && !ordinal) add_import(name, shname);   // 最短名代表
        else                    add_import(name, ordinal);  // 或最后一个序数
    }
}
soimpdlls = ilinker->build();
```

`addStubImports`（`pefile.cpp:1009-1015`）与架构子类给存根链接器定义的符号（`p_w32pe_i386.cpp:200-211`、`p_w64pe_amd64.cpp:203-211`）表明：存根通过**新表中这些 thunk 槽的地址**间接调用 API（符号值 = thunk 在新表中的最终 RVA 减去 `rvamin` 基准）。

`processImports2`（`pefile.cpp:1017-1026`）在新 PE 头布局确定后执行重定位并产出最终 blob `oimpdlls`；`pack0` 把它写入 UPX2 节并让新的导入数据目录指向它（`pefile.cpp:2790-2793`），写入文件在 `pefile.cpp:2946`。实验中 `x1.imp` 长度 **376 = 加壳样本 `DD[IMPORT]` 的 size `0x178`**，二者逐字节对应；`objdump -p` 对加壳样本输出的导入表与自研解析器、`x1.imp` 描述符走查三者完全一致。

### 2.3 加壳 PE 的整体结构变化

`pack0`（`pefile.cpp:2466-2985`）生成全新的 PE 头 `oh`（先 `memcpy(&oh, &ih, sizeof_oh)` 复制原头，再覆盖入口/节/目录等，`pefile.cpp:2742`），典型三节布局（`pefile.cpp:2831-2891`，实测值）：

| 节 | 实测 RVA/属性（sample32） | 标志 | 内容 |
|---|---|---|---|
| `UPX0` | RVA `0x1000`，vsize `0x14000`，rawsize 0 | `0xe0000080` RWX+未初始化数据 | 解压目标镜像空间（BSS 式） |
| `UPX1` | RVA `0x15000`，raw `0x600` | `0xe0000040` RWX | 标识/UPX 头 + 压缩载荷 + 解压存根 |
| `UPX2` | RVA `0x16000`，raw `0x200` | `0xc0000040` RW | 资源、**新导入表 `oimpdlls`**、导出、存根重定位 |

入口点被改为存根入口（实测 sample32 `Entry RVA=0x152e0`，real32 `0x49760`）。同时：

- 新头的 `IAT`（目录 12）与 `BOUND_IMPORT`（目录 11）置零（`pefile.cpp:2752-2755`）；加壳样本解析均为 `DD[12 IAT] RVA=0 size=0`；
- **安全证书目录（目录 4）在打包前被清除**（`pefile.cpp:2492-2493`）——UPX 不保留数字签名目录，这是所有 UPX 包的常态，不能视为篡改证据；
- COFF 头 `TimeDateStamp`、子系统、`ImageBase`、机器类型等随 `oh` 复制保留：实测 real32 原始/加壳时间戳均为 `0xfadcbb1f`、real64 均为 `0xb834ce57`、夹具均为 `0x67000000`；
- 重定位处理受 `--strip-relocs` 与 ASLR 影响（`handleStripRelocs`，`pefile.cpp:2319-2349`）：非 DLL、无 `DYNAMIC_BASE` 且镜像基址 ≥ 默认基址时默认剥离原重定位（夹具 sample32 加壳后 `Characteristics=0x0103` 含 `RELOCS_STRIPPED`，且无基址重定位目录）；DLL 或带 ASLR 的真实 zig 样本默认保留重定位（real32 加壳后仍 `0x8140` 且 `DD[5 BASERELOC] RVA=0x4a354 size=0xc`，那是存根自身 PESOCREL 的一条 HIGHLOW 重定位，`callProcessStubRelocs` 在 `pefile.cpp:2448-2456`）。

---

## 3. 导入还原的实现：运行时存根与 `upx -d`

### 3.1 运行时还原例程（存根）

i386 存根的导入段在 `src/stub/src/i386-win32.pe.S:104-162`（`section PEIMPORT` … `PEIMDONE`），amd64 对应 `src/stub/src/amd64-win64.pe.S:265-348`，逻辑同构。以 i386 为例，伪代码即：

```asm
lea  edi, [esi + compressed_imports]     ; 指向 x0 预处理流
next_dll:
mov  eax, [edi]                ; dll 名在 oimpdlls 内偏移
or   eax,eax ; jz imports_done
mov  ebx, [edi+4]              ; 原 IAT 目标 RVA（+esi 基址）
lea  eax, [eax + esi + start_of_imports] ; DLL 名实际地址（新表 blob）
call [esi + LoadLibraryA]      ; 用新表 KERNEL32 thunk 调 LoadLibraryA
xchg ebp, eax                  ; ebp = 模块句柄
next_func:
mov  al, [edi]; inc edi; or al,al; jz next_dll
; 按标签分流：0x01 名字 -> 跳过 NUL；0xff 序数 -> push 序数；
; 0xfe kernel32 序数 -> 直接读新表中已由加载器解析的 thunk 值
; 否则按名：push 名字，repne scasb 定位尾
push ebp
call [esi + GetProcAddress]    ; 逐函数解析
mov  [ebx], eax ; add ebx,4    ; 写回【原程序 IAT 槽】
jmp  next_func
失败时：DLL 走 popa+ret 0xc（PEIERDLL），EXE 调 ExitProcess（PEIEREXE）
```

之后存根执行反过滤、（必要时）重定位应用、DEP 兼容处理（`VirtualProtect` 改 PE 头页属性）、TLS 回调模拟、清栈，最终跳到 `original_entry`（`PEDOJUMP`）。

对加壳样本 `packed2/sample32.upx.exe` 的反汇编（`runs/packed32-stub.disasm.txt`，objdump 以首选基址 `0x400000` 标注 VMA）给出逐条指令级印证：

**表 1：加壳存根导入重建例程的实测指令与解析关系**

| 地址(VMA) | 指令 | 源码对应 | 解析到的加壳导入表位置 |
|---|---|---|---|
| `0x004153b3` | `lea edi,[esi+0x13000]` | `lea edi,[esi+compressed_imports]` | `cimports=0x13000`（预处理流 RVA） |
| `0x004153c2` | `lea eax,[eax+esi+0x15000]` | `lea eax,[eax+esi+start_of_imports]` | `start_of_imports=0x15000 = 导入表 RVA 0x16000 − rvamin 0x1000`；`eax` 为 x0 中的 DLL 名偏移（如 `0xd9`→`KERNEL32.DLL`） |
| `0x004153cf` | `call [esi+0x15094]` | `call [esi+LoadLibraryA]` | 位移 `0x15094 = −0x1000 + thunk RVA 0x16094`，即新表 KERNEL32 首个 thunk `LoadLibraryA`（解析值见 `runs/sample32.upx.parse.txt`） |
| `0x004153e8` | `mov eax,[eax+esi+0x15000]` | `PEK32ORD` 的 `mov eax,[eax+esi+kernel32_ordinals]` | `0xfe` 记录复用 `x1+0xa0` 槽，盘中值 `0x80000007`（kernel32 序数 7，加载器已解析） |
| `0x004153fd` | `call [esi+0x1509c]` | `call [esi+GetProcAddress]` | thunk RVA `0x1609c = GetProcAddress` |
| `0x0041540e` | `call [esi+0x15098]` | `PEIEREXE` 的 `call [esi+ExitProcess]` | thunk RVA `0x16098 = ExitProcess`（仅 EXE 含此槽） |
| `0x00415414` | `mov ebp,[esi+0x150a4]` | `mov ebp,[esi+VirtualProtect]`（PEDEPHAK） | thunk RVA `0x160a4 = VirtualProtect` |
| `0x00415451` | `jmp 0x401000` | `PEDOJUMP` 跳 `original_entry` | 原夹具入口 RVA `0x1000` + 镜像基址 `0x400000` |

这直接证明：**存根的动态解析能力只依赖新表中的 4 个 KERNEL32 名字 thunk 与 kernel32 序数 thunk**；新表中 `ADVAPI32!RegCloseKey`、`USER32!SetTimer`、`WS2_32!ORDINAL 16` 等代表槽在存根代码中没有任何引用——反汇编中对新表 thunk 的直接引用只有三处 `call [esi+disp]`（`LoadLibraryA=0x15094`、`GetProcAddress=0x1509c`、失败路径 `ExitProcess=0x15098`）与一处 `mov ebp,[esi+0x150a4]`（`VirtualProtect`，随后 `call ebp`），另有 `0x150a0` 序数槽经 `mov eax,[eax+esi+0x15000]` 数据读取。它们的作用是让这张表成为 Windows 加载器可消费的合法导入目录（并顺带让加载器预载这些 DLL、解析一个函数），而真正的业务导入由 x0 流驱动重建。

### 3.2 离线还原 `upx -d`

`PeFile::unpack0`（`pefile.cpp:3230-3404`）的流程：定位打包头 → 读取并解压主载荷到 `obuf` → 读取尾部 `extra_info`（原始可选头、原始节表、导入元数据 `cimports/dllstrings`、重定位元数据、资源计数、exact 尾 trailer）→ 反过滤器 → 按模式重建各结构 → 写出还原 PE。

导入重建在 `PeFile::rebuildImports`（`pefile.cpp:3139-3227`）：

- 从解压缓冲中的 x0 流逐条读取 DLL 名偏移与原 IAT 目标；
- 若 `dllstrings != 0`（常见连续布局，`inamespos` 为名字区起始 RVA），在还原镜像中重新铺设 DLL 名与 `IMAGE_IMPORT_BY_NAME`（含 2 字节对齐），重写描述符的 `Name` 与 `FirstThunk`，并把每个 thunk 槽写为「名字记录 RVA」或「序数标志」；
- 否则把名字记录 `memmove` 回原始位置（处理重叠）；
- `set_oft` 仅对 WinCE ARM 为真（`PeFile32::unpack`，`pefile.cpp:3518-3521`）；Win32/Win64 桌面 PE **不重建 `OriginalFirstThunk`**，故还原文件中描述符 `OFT=0`、由 `FirstThunk` 兼任查找表——这是实测所有 legacy 脱壳样本的共同结构。

模式分支（`pefile.cpp:3315-3325`）：

```cpp
if (exact) {
    if (trailer.flags & pe_exact_imports)
        extra_info += 8;          // exact 不调用 rebuildImports：原始导入结构未被破坏
} else {
    rebuildImports<LEXX>(extra_info, ord_mask, set_oft);
}
if (!exact || (trailer.flags & pe_exact_relocs))
    rebuildRelocs(...);
rebuildTls();
if (!exact) rebuildExports();
...
if (!exact) { ODADDR(PEDIR_IAT)=0; ODSIZE(PEDIR_IAT)=0;
              ODADDR(PEDIR_BOUND_IMPORT)=0; ODSIZE(PEDIR_BOUND_IMPORT)=0; }
```

`--exact`（v14）在打包时把**原始 PE 头字节、原始节表与节间间隙**原样存入载荷/间隙区，并在尾 trailer 记录标志与间隙大小（`pefile.cpp:2608-2653`）；脱壳时按原始节序与间隙逐字节复原（`pefile.cpp:3381-3400`）。实测 `packed2/sample32.exact.exe` 脱壳产物 `unpacked/sample32.exact.un.exe` 与原 `samples/sample32.exe` 的 sha256 均为

```
fd450e89fded07b29d740de7549f183c12a6405e0683e9330d0c60ceeb16f7c5
```

即**字节级一致**。

### 3.3 还原完整性的实测

用 `scripts/compare_imports.py` 提取「(DLL 小写名, 种类, 名字/序数)」语义集合（忽略顺序与 OFT/ILT 布局），对全部 5 组 legacy 往返做比对（`runs/import-comparisons.txt`）：

**表 2：原始 ↔ `upx -d` 语义导入集合比对**

| 原始样本 | 架构/类型 | 原始条目 | 脱壳条目 | 集合相等 | 缺失/多出 |
|---|---|---:|---:|---|---|
| `samples/sample32.exe` | PE32 EXE（夹具，含序数/混合） | 22 / 6 DLL | 22 / 6 | **True** | 0 / 0 |
| `samples/sample64.exe` | PE32+ EXE（夹具） | 22 / 6 | 22 / 6 | **True** | 0 / 0 |
| `samples/sample32dll.dll` | PE32 DLL（夹具） | 22 / 6 | 22 / 6 | **True** | 0 / 0 |
| `real/real32.exe` | PE32，zig/mingw 真实程序，ASLR，12 DLL | 60 / 12 | 60 / 12 | **True** | 0 / 0 |
| `real/real64.exe` | PE32+，同上 | 60 / 12 | 60 / 12 | **True** | 0 / 0 |

对夹具 sample32 还做了整文件字节 diff（原始 vs legacy 脱壳，同为 68608 字节）：差异仅 5 个聚集区——COFF `Characteristics` 的 `RELOCS_STRIPPED` 位（1 字节）、基址重定位目录被清零（头中 2 处）、IAT 目录被清零（头中 2 处）、**导入描述符数组按 UPX 排序重写且 OFT 字段归零**（文件偏移 `0x830-0x8a6`，118 字节）、原始 `.reloc` 块被打包期填充覆盖（`0xa01-0xa14`）；**`.text` 代码区（含全部 `call [IAT]` 调用点与反过滤还原）逐字节未变**。真实 ASLR 样本以 `--strip-relocs` 默认关闭路径打包，脱壳后 `DD[5 BASERELOC]=(0x43000,0xdfc)` 等原始目录恢复（见 `runs/real32.un.parse.txt`）。

---

## 4. 三层证据关系的判定（问题 1）

### 4.1 三个证据层的定义与实测内容

**表 3：证据分层与证明力**

| 证据层 | 在加壳文件中的载体 | 实测内容（sample32 / real32） | 能证明什么 | 不能证明什么 |
|---|---|---|---|---|
| **L0 原程序声明导入 + 调用点**（ground truth） | 原 PE 的导入目录/ILT/IAT 与 `.text` 中 `call/jmp [IAT槽]`；打包后位于压缩载荷内，脱壳后恢复 | 夹具 22 项（`CreateFileA`…`SHELL32!256/257` 等）；real32 60 项/12 DLL；`.text` 调用点指向原 IAT RVA（如夹具 `FF 15 <0x402168>` 指向 KERNEL32 IAT `0x2168`） | 原程序**声明**的依赖与代码中**实际引用**的槽位（二者在正常编译器产物中一致；动态解析/延迟导入除外） | 加壳状态下磁盘静态不可直接观测 |
| **L1 加壳静态特征**（安全产品静态扫描/聚类实际看到的） | `UPX0/UPX1/UPX2` 节名、`UPX!` 魔数（`src/conf.h:553` `UPX_MAGIC_LE32=0x21585055`，实测文件偏移 0x1f5）、入口在 UPX1、高熵 UPX1、**新最小导入目录**、`upx` 打包头 | 节名/魔数 strings 可见；导入表 10/15 项；UPX1 熵 7.91（real32）/5.74（夹具），UPX2 导入 blob 熵 3.98/3.13；`strings` 可见 `LoadLibraryA/GetProcAddress/VirtualProtect/ExitProcess` 与代表名 `RegCloseKey/SetTimer/CoInitialize/...`，**不见** `CreateFileA/RegisterClassExA` 等原函数名 | 高置信识别「UPX 家族壳」、版本（13/14）、架构、压缩方法/级别；粗粒度的**原始 DLL 名单**（6/6、12/12 全保留） | 不能给出原程序函数级行为画像；代表函数不代表调用；高熵区内容不可按字符串规则直接解释 |
| **L2 存根所需导入**（stub 代码直接引用） | L1 导入表中被存根重定位符号引用的 KERNEL32 thunk | 仅 `LoadLibraryA`/`GetProcAddress`/`VirtualProtect`（+EXE 的 `ExitProcess`）与 kernel32 序数 thunk；反汇编交叉引用见表 1 | 证明存根具备「动态加载 DLL + 解析 API + 改页保护 + 失败退出」的自解压引导能力——这是**所有 UPX PE 存根的固定行为** | 与原程序业务行为无关；不能归因于被壳程序 |
| **L3 原程序实际调用的还原态** | 运行时存根重建的原 IAT（内存）；或 `upx -d` 产物 | 语义集合 100% 还原（表 2）；代码字节不变、调用点 RVA 不变；exact 模式字节一致 | 可对原程序做完整导入/调用图归因 | 还原产物的结构归一化差异需正确解析（§5） |

### 4.2 证据关系的性质

1. **L1 ← L0 是「有损转换 + 压缩承载」关系，不是同一证据的换名。** 转换规则是确定性的源码逻辑（§2）：存根导入**新增**；原函数级导入**序列化进压缩流**（x0）而**不进入**磁盘导入目录；每个原始 DLL 保留一个由机械规则选出的代表；kernel32 按名导入被整体替换为存根四件套，仅序数因 Windows 解析兼容性被提升为直接 thunk。
2. **L2 ⊂ L1 且 L2 是 L1 中唯一被存根代码消费的部分。** L1 中每个外来 DLL 的代表槽由加载器解析（因此导入表合法、DLL 被预载），但存根从不读取这些槽；它们是 `ImportLinker`「一次 `add_import` 同时产出 DLL 名节 + 描述符 + thunk」这一实现方式的副产物。换言之，**代表项的存在是为了把原始 DLL 名字符串合法地装进导入目录 blob，供存根 `LoadLibraryA` 使用**（x0 中每条 DLL 记录的第一个 u32 就是该名字在 `x1` 内的偏移，注解输出已闭环验证）。
3. **L3 的证据链在 UPX 自身体系内闭合且可验证**：x0 流 → 存根/rebuildImports → 原 IAT 槽（RVA 与原描述符 `FirstThunk` 相同）；`.text` 调用点因过滤器可逆而逐字节保留。因此「加壳导入特征 → 原程序行为」的正确推断路径是**先还原再归因**，而不是直接把 L1 的函数名当 L3。
4. **聚类所使用的 L1 特征向量主要度量「壳」而非「程序」**：固定的存根四件套、UPX 节/魔数、版本相关布局，加上「每 DLL 最短名/末序数」这一对名字表长度与顺序敏感的 token。两个功能完全不同的程序只要：同版本 UPX、同架构、恰好共享若干 DLL 且最短名相同（如 CRT 的 `free`/`exit`/`fflush`/`strncmp`、常见的 `recv`/`send`、`MessageBoxA`），其 L1 导入向量就会高度趋同。实测 real32 中 WS2_32 的代表是 `recv`（与 `send` 同为 4 字符，因 ILT 序中 `recv` 在前而中选），CRT 各 API 集的代表全是 `free/exit/fflush/strncmp/__p__environ` 这类极通用符号——**这些 token 出现在聚类向量里的信息量接近于「该程序链接了常见系统库」**。

### 4.3 一个重要的保留信号：DLL 名单

与函数级信息不同，**原始导入涉及的 DLL 集合在 L1 中完整保留**（每个原始 DLL 至少生成一个描述符，`ImportLinker::hasDll` 仅去重同名）。这是因为 DLL 名同时是存根 `LoadLibraryA` 的参数来源。因此：

- 「该加壳样本的原始程序依赖 `WS2_32.dll`、`ADVAPI32.dll`、`api-ms-win-crt-*` 等」这一**粗粒度出处判断**有源码与实测支持，误造 DLL 的可能性低（UPX 只转换既有导入表，不会凭空发明 DLL）；
- 但「它调用了这些 DLL 中的哪些函数、以什么顺序/频率、是否用于恶意目的」无法从 L1 得出；代表函数甚至可能是与高危行为无关的最短名。

---

## 5. 还原后可用于归因的信息，与「不足以证明行为变化」的差异（问题 2 前半）

### 5.1 还原后仍可用于归因的信息

经 `upx -d`（或沙箱/内存脱壳）后，以下信息恢复且经实验核对：

1. **完整语义导入集**：全部 DLL 名、函数名/序数、数量与归属（表 2 五组全对等）。这是导入类检测与聚类的正确输入。
2. **IAT 槽 RVA 与代码调用点的对应关系**：重建目标就是原始 `FirstThunk` RVA（x0 记录第 2 个 u32 保证）；`.text` 经反过滤后逐字节不变（夹具字节 diff 证明），因此 `call dword ptr [IAT槽]` 的调用图、相对/绝对引用、过滤器造成的指令变换全部可逆还原。
3. **原始 PE 元数据**：COFF 时间戳（打包期即保留）、子系统（GUI/CUI）、镜像基址、机器架构、DLL/EXE 标志、`DllCharacteristics`（ASLR/NX/CFG 等，`--force` 下可能按 UPX 策略改写 GUARD_CF/FORCE_INTEGRITY，`pefile.cpp:2483-2542`）。
4. **资源**：`processResources`/`rebuildResources` 重建资源目录与数据（含图标、版本信息、manifest；UPX 对图标有保留策略，`pefile.cpp:2090-2186`），版本资源中的厂商/产品字符串仍是归因要素。
5. **导出表**（EXE 默认压缩导出时重建，`pefile.cpp:1287-1400`、`unpack0` 中 `rebuildExports`）、**TLS 目录与回调**（存根还会模拟执行 TLS 回调，`i386-win32.pe.S:242-255`）、**重定位表**（非剥离路径重建；ASLR 样本实测恢复）。
6. **`--exact` 产物字节级等于原文件**（sha256 验证），此时连 ILT/OFT、证书之外的所有原始字节都可直接用于既有规则与签名校验流程（注意 UPX 打包本身已移除证书目录，exact 还原的是「被打包的那个未签名/已去目录文件」；若原文件带签名，签名目录在打包阶段即被移除，见下）。
7. **壳本身的归因信息**：UPX 版本（13/14 与 git 版本可由打包头/`--fileinfo` 得到）、压缩方法（NRV2B/D/E、LZMA）、过滤策略、是否 `--exact`、是否剥离重定位——这些对「样本用了什么工具链/是否自动化批量加壳」的归因有价值。

运行时路径下，存根重建的 IAT 槽中是**已解析的真实 API 地址**，内存取证/EDR 可直接观测到 `LoadLibraryA` 后的模块与 `GetProcAddress` 结果以及向原 IAT 的写入，这对行为归因最直接。

### 5.2 还原产物与原始文件的结构性差异（均为 UPX 确定性变换，不能证明行为变化）

以下差异在「原始 → UPX → `upx -d`」的良性夹具与真实程序上同样出现，属于**格式归一化**而非程序行为改变：

| 差异 | 成因（源码） | 归因含义 |
|---|---|---|
| 导入描述符顺序被重排（KERNEL32 优先，其余按 `strcasecmp`；加壳表内另按编码名排序） | `UDll::compare` 排序（`pefile.cpp:1060-1086, 1135`）与 ImportLinker 节名排序 | 顺序无行为意义；集合不变即可 |
| 还原描述符 `OFT=0`，无独立 ILT，`FirstThunk` 兼任查找表 | `set_oft` 仅 WinCE 为真（`pefile.cpp:3519`）；`rebuildImports` 不回写 OFT（`pefile.cpp:3192-3194`） | 仍是合法 PE；严格依赖 OFT≠0 的解析器需适配 |
| 还原文件 `DD[IAT]`、`DD[BOUND_IMPORT]` 被清零 | `unpack0` 末尾 `pefile.cpp:3343-3348`；打包头同样清零（`pefile.cpp:2752-2755`） | IAT 目录本就是提示性目录；绑定导入在现代系统无作用 |
| 默认剥离重定位的包，脱壳头带 `RELOCS_STRIPPED` 且基址重定位目录清零、原 `.reloc` 块被填充覆盖 | 打包期 `handleStripRelocs`+`processRelocs` 剥离分支（`pefile.cpp:559-578, 2319-2349`）与脱壳期标志传播（`pefile.cpp:3308-3313`） | 对固定基址、无 ASLR 的 32 位程序是 UPX 设计内行为；不影响在首选基址运行 |
| 节名变为 `UPX0/UPX1/UPX2`、节数 2-4、入口移到存根、`SizeOfImage` 变化 | `pack0` 布局（`pefile.cpp:2700-2891`） | 壳的定义性特征，不是原程序被篡改 |
| 校验和清零 | `oh.chksum = 0`（`pefile.cpp:2747, 3352`） | UPX 不重算校验和；加载器对 EXE 不强制 |
| 数字签名/证书目录被移除 | 打包时清除 `PEDIR_SECURITY`（`pefile.cpp:2492-2493`） | 任何 UPX 包都无原签名；「加壳后无签名」是预期，不能据此判定恶意或篡改 |
| 加壳导入表出现原程序没有的「代表函数」（如 `RegCloseKey` 作为 ADVAPI32 唯一槽）与存根四件套 | §2 转换规则 | 是壳的合成内容；归因时应丢弃 L1 函数级 token、以还原集为准 |
| 压缩/过滤导致的高熵与代码字节变化（打包态） | 压缩 + 可逆过滤器 | 脱壳/解压后代码字节恢复（实测） |

**什么样的差异才构成「超出标准 UPX、值得告警」的证据**：

- `upx -d`/`upx -t` 失败或 `canUnpack0` 判定「file is modified/hacked/protected」——UPX 自身在识别到节名以 `UPX` 开头但打包头缺失、且在入口附近两次搜到其特征 stub 字节 `8b 1e 83 ee fc 11 db`（`mov ebx,[esi]; sub esi,-4; adc ebx,ebx`）时会抛出该警告（`pefile.cpp:3414-3454`），说明存在**修改版 UPX 或事后补丁**；
- 打包头版本/方法与存根代码不一致、x0 流与新表交叉引用断裂、节布局与 UPX 常规不符、附加未知节/ overlay 或多层嵌套；
- 还原后的导入/代码与加壳前的可信基线矛盾（例如还原出的 API 集合与 x0 元数据不符）；
- 这些才是「壳被武器化/样本被二次处理」的信号；§5.2 表格中的归一化差异不在此列。

---

## 6. 检测规则的误报与漏报风险评估（问题 2 后半）

### 6.1 误报（FP）风险

1. **「存根四件套」规则天然高 FP。** `LoadLibraryA + GetProcAddress + VirtualProtect (+ExitProcess)` 是所有自解压/动态解析代码的通用最小集，也是 UPX 存根的固定导入；大量合法软件（开源工具、安装器、自解压包、调试/打包工具本身）经 UPX 发布后都呈现该向量。单独以这四个 API（甚至加 `VirtualProtect` 这种常见内存操作 API）定恶，误报面很大。
2. **UPX 标记规则是「壳检测器」而非「恶意检测器」。** `UPX0/UPX1/UPX2` 节名 + `UPX!` 魔数 + 打包头的组合对「是否 UPX 标准壳」精度很高，但 UPX 是 GPL 开源、被合法软件与恶意软件同等使用的工具；把 UPX 标记直接作为恶意得分，会对所有合法 UPX 分发（包括本仓库生态中的大量命令行工具）产生系统性误报。
3. **代表 token 规则的语义错配导致「看似命中高危 API，实为最短名副作用」。** 例如规则若写「加壳导入表含 `WS2_32!recv` 或 `ADVAPI32!RegCloseKey` → 网络/注册表行为」，在我们的样本中 `recv` 只是 4 字符最短并列中选、`RegCloseKey` 只是 ADVAPI32 三个导入里名字最短者；原程序真正的网络/注册表调用（`WSAStartup/connect/send`、`RegOpenKeyExA/RegQueryValueExA`）在压缩流中。这类规则会把**链接了这些 DLL 的任意程序**判成对应行为，且 token 随导入表长度/顺序变化，稳定性差。
4. **聚类特征趋同造成的「家族误聚」。** 以 L1 导入向量聚类时，簇内相似性主要来自 UPX 版本/选项/架构与通用系统库词汇（见表 3 与 §4.2 第 4 点）；不同家族可能落入同一簇，同一家族若换 UPX 版本/选项或改用修改版壳又可能分散。把簇标签直接当家族归因，会同时制造误关联与漏关联。
5. **DLL 名单信号的粒度陷阱。** 「含 `api-ms-win-crt-*`、`KERNEL32`」几乎是所有现代 MSVC/mingw 程序的公共底座；「含 `WS2_32`」只说明声明了网络依赖，不说明存在恶意 C2。需要与还原后的函数级调用、代码行为合取。

### 6.2 漏报（FN）风险

1. **函数级 API 特征在标准 UPX 包上对纯静态规则不可见。** 原程序全部函数名与 IAT 内容在压缩的 x0 流/镜像中（实验中加壳文件 strings 找不到 `CreateFileA` 等）；基于导入名/YARA 字符串/导入哈希的规则若不先脱壳，对 UPX 样本的函数级特征命中率接近零。压缩还可能在字面量运行中残留少量明碎片段（实验中压缩流里可见被 token 打断的夹具填充串），但无法支撑结构化导入识别。
2. **修改版/定制 UPX 绕过标记。** 恶意方常重命名节、抹除 `UPX!`、修改存根字节或使用 UPX 派生壳；此时节名/魔数规则失效（UPX 自身的 `canUnpack0` 都只能以启发式字节扫描并提示「possibly modified/hacked」，`pefile.cpp:3430-3452`）。
3. **剥离重定位/ASLR 组合与架构覆盖。** 32 位固定基址默认剥离重定位、64 位与 ASLR 保留重定位、ARM64/Windows CE/EFI 等分支布局各异（本报告只实测 i386/amd64 桌面 EXE/DLL）；只按单一布局写的解析器/脱壳器会在其他分支漏处理。EFI 镜像根本不支持 UPX 导入转换（`pefile.cpp:1030-1034`），而 `--exact` 拒绝 EFI/CE（`pefile.cpp:2470-2471`）。
4. **运行时还原的时序与环境。** IAT 重建发生在进程启动后、OEP 之前；纯磁盘扫描、不模拟执行且不做内存提取的产品看不到重建后的 IAT；在不支持的 Windows 版本/策略下存根 `GetProcAddress` 失败路径会直接退出（`PEIEREXE`），样本可能「不运行」但磁盘特征仍在——静态产品若因无法运行而跳过分析也会漏。
5. **多层壳/壳中壳/加壳后补丁**超出 `upx -d` 单轮还原能力；本报告的完整性结论仅覆盖单层标准 UPX。

### 6.3 对检测与聚类工程的建议

1. **把「壳识别」与「恶意判定」拆成两级**：L1 结构特征（节名/魔数/打包头/最小导入向量）只用于打 `UPX-packed` 标签与选择脱壳路径；恶意判定必须基于还原后的 L0/L3（完整导入集 + 调用图 + 代码 + 资源/字符串）或运行时 IAT/OEP 事件。
2. **静态管线内置 UPX 还原**：对标准 UPX 可直接使用 `upx -d` 等价解析（注意在隔离环境处理不可信样本；解析不等于执行），或实现 x0 流解码 + 重建 IAT 的静态还原；解析还原产物时容忍 `OFT=0`、描述符重排、目录清零（§5.2）。对 `--exact` 样本可获得字节级原文件。
3. **导入类规则使用还原集而非加壳表**；若只能用 L1，则仅采用「原始 DLL 名单」这一粗粒度信号并与其他高权重证据（代码中可疑指令/字符串/资源、异常元数据、信誉）做合取，**不要**对代表函数名赋行为权重。
4. **聚类应使用脱壳后特征**（还原导入哈希、调用图、代码哈希、资源/版本信息），L1 向量可作为「加壳工具/批次」维度单独聚类，用于发现同一打包操作的样本批次，而非家族归属。
5. **覆盖变体与对抗**：加入对修改版 UPX 的启发式（存根代码模式、打包头结构、`canUnpack0` 式双 magic 扫描）、内存脱壳/IAT 重建监控、多层壳迭代脱壳；对合法 UPX 软件建立白名单/签名/发布者信誉以控制 FP。
6. **评估指标要分层报告**：分别统计「壳检出率」「脱壳成功率」「还原后规则命中率」「误报率」，避免用加壳文件上的函数级规则命中率来衡量产品对 UPX 样本的能力。

---

## 7. 对题目所述现象的直接回应

题目指出「PE 加壳后的导入特征会被安全产品用于聚类和识别，但这些特征不一定代表原程序」。本分析从 UPX 实现层面给出了机制性解释与实测证据：

- 安全产品在加壳 PE 上采集到的导入特征，是 **UPX 导入转换的输出**：固定的存根导入（L2）+ 机械选取的每 DLL 一个代表 + 被压缩承载的完整原始导入（L0/L3）。它与原程序真实调用之间隔着「序列化压缩 → 运行时/脱壳重建」两个阶段，**不存在加壳表函数项与原程序调用的一一对应**。
- 因此，基于加壳导入特征的聚类/识别实质上主要在聚类 **UPX 版本、选项、架构与通用库词汇**；把簇标签或单个代表 API 当作原程序行为/家族证据，在证据法上属于「把转换产物误当原始物证」。
- 好在 UPX 的转换是**可逆且信息保真**的（语义集合 100% 还原、exact 字节一致、代码字节不变）：安全产品只要完成还原，就能重新获得可用于归因的完整导入与调用关系；还原中的结构差异是确定性的、可解析的，不应被误判为行为变化或篡改。
- 检测体系的正确姿态是：**承认 L1 特征对「壳」的高识别力与对「程序行为」的低证明力，把归因流程推进到还原层，并对修改版壳与运行时还原环节保持覆盖。**

---

## 附录 A：复现实验与产物索引（`pe-evidence/`）

```
pe-evidence/
├── scripts/
│   ├── pe_lab.py            # 受控 PE 构造器 + PE/导入表解析器（build / parse）
│   ├── annotate_imp.py      # 解码 x0.imp 预处理流并与 x1.imp 交叉引用
│   └── compare_imports.py   # 两个 PE 的语义导入集合比对
├── samples/
│   ├── spec32.json/spec64.json/spec32dll.json   # 受控导入规格
│   ├── sample32.exe / sample64.exe / sample32dll.dll   # 生成的原始夹具
│   └── *.meta.json
├── real/
│   ├── real_app.c           # zig/mingw 真实 C 程序（多 DLL/网络/注册表/COM/CRT）
│   ├── real32.exe real64.exe                    # zig 0.17.1 交叉编译产物
│   ├── real32.upx.exe real64.upx.exe            # UPX 加壳
│   └── real32.un.exe real64.un.exe             # upx -d 还原
├── packed2/                 # 夹具的 5 种打包变体（default/exact/norelstrip/64/dll）
├── unpacked/                # 夹具的 upx -d 产物（含 exact 字节一致样本）
├── dumps/                   # 插桩 UPX 导出的中间 blob：x0.imp(309B) x1.imp(376B) il0/il1.imp
└── runs/                    # 全部解析日志、打包/脱壳日志、反汇编、注解与比对结果
    ├── orig32.parse.txt / orig64.parse.txt / orig32dll.parse.txt
    ├── sample32.upx.parse.txt / sample64.upx.parse.txt / sample32dll.upx.parse.txt
    ├── sample32.exact.parse.txt / sample32.norelstrip.parse.txt
    ├── unpacked32.parse.txt / unpacked64.parse.txt / unpacked32dll.parse.txt / unpacked32-norel.parse.txt
    ├── real32.orig.parse.txt / real64.orig.parse.txt / real32.upx.parse.txt / real64.upx.parse.txt
    ├── real32.un.parse.txt / real64.un.parse.txt
    ├── x0-annotated.txt          # x0 流逐条解码（表 1 数据来源）
    ├── import-comparisons.txt   # 表 2 比对输出
    ├── packed32-stub.disasm.txt # 表 1 反汇编
    └── pack*.log / unpack*.log / real*.pack.log / real*.unpack.log
```

关键复现命令（仓库根目录下；UPX 为本工作区构建的 `build/release/upx`）：

```bash
cd pe-evidence
# 1) 受控样本
python3 scripts/pe_lab.py build samples/spec32.json samples/sample32.exe
python3 scripts/pe_lab.py build samples/spec64.json samples/sample64.exe
python3 scripts/pe_lab.py build samples/spec32dll.json samples/sample32dll.dll
# 2) 真实样本（需 zig；本次使用 pip --target 安装的 ziglang 0.17.1）
ZIG=tools/pylibs/ziglang/zig
$ZIG cc -target x86-windows-gnu      -O2 real/real_app.c -o real/real32.exe -lws2_32 -luser32 -ladvapi32 -lole32
$ZIG cc -target x86_64-windows-gnu   -O2 real/real_app.c -o real/real64.exe -lws2_32 -luser32 -ladvapi32 -lole32
# 3) 打包 / 自测 / 脱壳
UPX=../build/release/upx
$UPX -v -o packed2/sample32.upx.exe samples/sample32.exe
$UPX --exact -v -o packed2/sample32.exact.exe samples/sample32.exe
$UPX -t packed2/sample32.upx.exe
$UPX -d -o unpacked/sample32.un.exe packed2/sample32.upx.exe
# 4) 分析
python3 scripts/pe_lab.py parse packed2/sample32.upx.exe --raw
python3 scripts/compare_imports.py samples/sample32.exe unpacked/sample32.un.exe
python3 scripts/annotate_imp.py dumps/x0.imp dumps/x1.imp 0x16000
objdump -p packed2/sample32.upx.exe
objdump -d -M intel --start-address=0x004152e0 --stop-address=0x00416000 packed2/sample32.upx.exe
cmp samples/sample32.exe unpacked/sample32.exact.un.exe   # 字节一致
```

`dumps/x0.imp`、`dumps/x1.imp` 的获取方式：临时取消 `src/pefile.cpp` 中 4 处转储注释（`ImportLinker::build` 的 `il0.imp`、`relocate_import` 的 `il1.imp`、`processImports2` 的 `x1.imp`、`processImports0` 的 `x0.imp`），`cmake --build build/release --target upx` 后在 `dumps/` 目录运行一次打包；取证完成后已 `git checkout -- src/pefile.cpp` 还原并重新构建，工作区源码无残留修改（仅新增未跟踪的 `pe-evidence/` 与本报告）。

### 方法学限制

- 实验宿主为 Linux，未在真实 Windows/Wine 中执行样本；运行时存根结论基于源码、存根反汇编与表引用的逐条核对，以及 UPX 自身 `upx -d`/`-t` 对同一数据结构的往返验证（证明数据可完整还原、容器自洽），未观测真实加载器下的执行轨迹。
- 受控夹具的填充节为高重复数据、代码为最小构造，故熵值等数值带有夹具特性；真实 zig 样本的熵（UPX1 7.91）与导入规模更接近实战，但仍为小规模自研程序。
- 风险评估为基于实现与样本的工程分析，未对具体商业安全产品的规则库做实测。

---

## 附录 B：关键源码索引

| 主题 | 位置 |
|---|---|
| PE 格式版本 13/14 | `src/pefile.h:47-48` |
| 存根固定导入四件套 | `src/pefile.cpp:1009-1015` |
| 原始导入解析、代表选择、x0 预处理流、原始区清除 | `src/pefile.cpp:1029-1259` |
| 新表内容集合（kernel32 序数特殊处理、每 DLL 代表） | `src/pefile.cpp:1142-1168` |
| `ImportLinker`（编码/排序/描述符/thunk/重定位） | `src/pefile.cpp:773-1003`（`add_import` 839-879，`build` 934-954，`relocate_import` 956-962） |
| 新表重定位与导出 `oimpdlls` | `src/pefile.cpp:1017-1026` |
| 重定位剥离默认策略 | `src/pefile.cpp:2319-2349`；stub 重定位落盘 `2448-2456` |
| 证书目录移除 | `src/pefile.cpp:2492-2493` |
| 新头复制/目录清零/导入目录挂载/节布局/写盘 | `src/pefile.cpp:2742`、`2752-2755`、`2790-2793`、`2831-2891`、`2946` |
| 脱壳导入重建 | `src/pefile.cpp:3139-3227` |
| `unpack0` 主流程与 exact/legacy 分支 | `src/pefile.cpp:3230-3404`（分支 3315-3325，输出目录清零 3343-3348） |
| 加壳识别与「modified/hacked」启发式 | `src/pefile.cpp:3406-3459`（stub magic `3440`） |
| PE32/PE64 脱壳参数（`set_oft`/序数掩码） | `src/pefile.cpp:3518-3521`、`3583`、`3529-3531`、`3591-3593` |
| i386 运行时导入重建汇编 | `src/stub/src/i386-win32.pe.S:104-162` |
| amd64 运行时导入重建汇编 | `src/stub/src/amd64-win64.pe.S:265-348` |
| `UPX!` 魔数 | `src/conf.h:553` |
