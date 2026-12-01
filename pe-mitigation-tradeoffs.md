# UPX 压缩 PE：体积收益与系统漏洞缓解机制、签名信任的取舍

> 分析对象：本仓库 UPX `5.3.2-git-733a65dfbb2f`（分支 `task/646`，HEAD `733a65d all: post-release version bump`），
> 关键路径 `src/pefile.cpp`、`src/p_w32pe_i386.cpp`、`src/p_w64pe_amd64.cpp`、`src/p_w64pe_arm64.cpp`、
> `src/options.cpp`、`src/main.cpp`、`src/packer.cpp`、`misc/cmake/pe_exact_test.cmake`。
> 结论由源码逐行分析 + 对本树构建出的 `build/release/upx` 做的实证实验共同支撑；实验产物与脚本保留在 `analysis/`。

---

## 0. 结论摘要（直接回答两个问题）

1. **加壳后"声明的保护"与"运行时实际的保护"在大多数默认路径上是一致的，但一致性来自 UPX 对新 PE 头的**确定性改写**，而不是原始程序的缓解机制被延续。** Windows 加载器在启动时只读取**加壳产物自身**的 PE 头（`DllCharacteristics`、LoadConfig、Debug 目录、Security 目录）来决定 ASLR/DEP/CFG/CET/代码完整性/签名策略；压缩流里的原始 PE 头不参与加载器策略。UPX 的处理分为四类责任边界：

   | 机制 | UPX 默认行为 | 显式强制选项下 | 加壳产物的声明/运行时一致性 | 责任边界 |
   |---|---|---|---|---|
   | DEP/NX（`NX_COMPAT 0x100`） | **原样继承**，从不清位 | 不提供关闭选项 | 一致：位保留→进程 DEP 策略开启；但 UPX 节被映射为 **RWX**（`UPX0/UPX1` 标志 `0xE0000080/0xE0000040`），运行时在可写可执行页上解压，违反 W^X 意图，严格动态代码策略（ACG 等）可能拦截 | UPX 负责转换；OS 按新头强制；发布者负责目标策略兼容性验证 |
   | ASLR（`DYNAMIC_BASE 0x40` + `HIGH_ENTROPY_VA 0x20`）与重定位 | 含该位的 EXE/DLL/EFI **自动保留重定位与该位**；amd64/arm64 stub 为 PIC，i386 stub 自带重定位块，原始重定位由 stub 运行时重新应用 | `--strip-relocs=1` 遇 ASLR 默认报错；加 `--force` 会**主动清除** `DYNAMIC_BASE/HIGH_ENTROPY_VA` 并置 `RELOCS_STRIPPED` | 默认路径一致且 ASLR 端到端有效；`--force` 路径是"显式降级后声明与运行时仍一致（固定基址）" | 降级必须由操作者用 `--force` 授权；UPX 不偷偷关 |
   | CFG（`GUARD_CF 0x4000` + LoadConfig `GuardFlags`/函数表） | **硬拒绝**：`CantPackException: GUARD_CF enabled PE files are not supported (use --force to disable)`（`--exact` 也不例外） | `--force` 时清 `GUARD_CF` 位，并把 LoadConfig 中 `GuardFlags` 改写为 `0x00000800`（仅 `SECURITY_COOKIE_UNUSED`，清掉全部 CF/RF 插桩位） | 加壳产物**明确声明 CFG 关闭**，加载器不会初始化 CFG，stub 可自由跳入解压后代码——声明与运行时一致（降级后的一致）。**不存在"保留 CFG 加壳"的支持路径**：CFG 元数据描述的是被压缩的原始代码，加载器在 stub 运行前消费 LoadConfig，而解压目标页当时为零 | UPX 以拒绝作为安全闸门；`--force` 是发布者承担的显式降级决策 |
   | CET 兼容（Debug 目录类型 20 `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS`，字值 `0x1`） | 若原始镜像声明则**保存并在产物中重新生成**该标记 | 无开关 | 标记被搬运/重建（实验在加壳产物中再次读到 `CET_COMPAT=True`）；但 UPX 不校验 stub/解压代码的 ENDBR 合规性，实际影子栈/IBT 强制取决于 OS/硬件策略与各段代码 | UPX 只搬运声明；CET 的实际强制由 OS/硬件与代码合规决定 |
   | FORCE_INTEGRITY（`0x80`） | **硬拒绝**：`image forces integrity check (use --force to remove)` | `--force` 清位 | 同 CFG：显式降级后声明与运行时一致 | 同上 |
   | Authenticode 签名（数据目录[4] `SECURITY`） | **无条件清零目录项**（`src/pefile.cpp:2491-2493`），无保留选项、无签名失效警告 | 任何选项都不能让加壳产物保留旧签名 | 加壳产物**必然无签名**（`osslsigncode verify` → `No signature found`）。证书字节通常作为 overlay 被默认复制到产物尾部且逐字节存活，但成为无目录指针的"孤儿" | 签名信任由签名者/CA 体系负责；UPX 只负责制造新 PE，不维护签名；**正确做法是加壳后用发布者证书重新签名** |
   | Manifest（RT_MANIFEST，资源类型 24） | **默认不压缩**（`src/options.cpp:84`），资源重建后整体搬运 | 可用 `--compress-resources`/`--keep-resource` 改变 | UAC `requestedExecutionLevel`/兼容性清单行为保留 | UPX 主动保护的兼容性机制 |
   | TLS 目录/回调、x64 `.pdata` 异常目录、资源/导出 | 专门解析、重定位、重建（TLS 索引对 DLL 保留） | — | 功能保留（实验中全部产物在 Wine 下运行成功） | UPX 负责重建正确性 |

   **一句话责任边界**：UPX 是"格式转换 + 体积优化"工具，不是安全保护机制；它对缓解位只做三种动作——**继承声明（NX/ASLR/CET/Manifest/TLS）、拒绝并要求显式授权降级（CFG/FORCE_INTEGRITY/ASLR 剥重定位冲突）、以及无条件切断签名绑定（Security 目录）**。加壳后进程实际受哪套缓解策略约束，取决于 UPX 写出的新头；原始程序的缓解配置在加壳运行期间不被加载器直接消费。

2. **脱壳恢复分三个层级，"字节恢复"与"签名信任重建"是两件不能混同的事：**

   - **默认 `upx -d`（非 exact）**：可无损解压出全部代码/数据并重建导入表、重定位、资源、TLS、导出，产物是**可运行的 PE**（本研究 7 个关键产物在 Wine 9 下全部运行并输出预期字符串，`upx -t` 自检通过）。但它**不是字节级复原**：恢复用的原始头是打包时已被改写的 `ih`（Security 目录已清零、`CheckSum` 置 0、IAT/BOUND_IMPORT 目录清零，`src/pefile.cpp:3343-3353`），导入表被重建（本研究签名样本解包后与原文件有 55 个差异区间，`.idata` 内大量 thunk 字节不同）；`--force` 造成的 CFG/ASLR 降级会**固化**在解包产物中。
   - **`upx --exact` 打包后再 `-d`**：保存原始头字节、原始节间隙与尾部元数据（`src/pefile.cpp:2608-2617, 2634-2653`），项目 CTest 以 `compare_files` 断言往返逐字节一致（`misc/cmake/pe_exact_test.cmake:21-22`）。本研究实测：签名样本 exact 往返后与原文件 `cmp` **逐字节相同**，`osslsigncode verify` **签名验证通过**。即只有字节级完全恢复时，原 Authenticode 签名才继续有效。
   - **签名信任不能靠"把证书字节放回去"重建**：证书 blob 经默认 overlay 复制在普通解包后确实逐字节回到文件尾，但 Security 目录项为 0；手工补回目录项后，`osslsigncode` 计算摘要报 **`MISMATCH!!! Signature verification: failed`**——因为默认解包重建过的头部/导入表字节已改变 Authenticode 覆盖的哈希。签名是对"特定原始 PE 字节"的密码学绑定，不是可随代码一起"脱"出来的属性。
   - **兼顾旧文件兼容与风险告知的策略**（详见第 5 节）：发布流水线采用"**默认加壳 → 核验产物缓解标志 → 对加壳产物重新签名（带时间戳）→ 在启用缓解策略的 Windows/EDR 环境冒烟 → 发布说明披露 UPX 与降级项**"；需要日后复原原签名文件时，归档原始文件或使用 `--exact` 版本（注意 exact 产物本身仍无签名、有格式约束与体积代价）；`-d` 的产物一律视为"重建文件"，若要分发必须重新签名。

---

## 1. 分析方法与实证环境

### 1.1 源码分析

通读并交叉核对了 PE 打包/解包主流程：

- `PeFile::pack0()`（`src/pefile.cpp:2467-2985`）：头校验、安全位处理、目录清零、节/overlay 计算、CFG 改写、TLS/LoadConfig/资源/导入/重定位处理、新 PE 头与 UPX 节布局、extra_info 写入。
- `PeFile::unpack0()`（`src/pefile.cpp:3230-3404`）与 `PeFile::canUnpack0()`（`src/pefile.cpp:3406-3459`）：解包重建与篡改检测。
- 各架构子类的 `needForceOption()`、loader 组装与符号定义（`p_w32pe_i386.cpp`、`p_w64pe_amd64.cpp`、`p_w64pe_arm64.cpp`、`p_wince_arm.cpp`）。
- 选项默认值与解析（`options.cpp`、`main.cpp`、`help.cpp`）、overlay 复制（`packer.cpp:431-469`）、官方测试规格（`misc/cmake/pe_exact_test.cmake`、`misc/testsuite/pe_exact_fixture.cpp`）与用户文档（`doc/upx.pod`）。

### 1.2 实验验证（可复现）

| 组件 | 版本/来源 |
|---|---|
| UPX | 本树 `build/release/upx`，`upx 5.3.2-git-733a65dfbb2f`（与源码 HEAD 一致） |
| PE 样本编译器 | Debian/Ubuntu `mingw-w64` GCC 13.2.0（`x86_64-w64-mingw32-gcc` / `i686-w64-mingw32-gcc`），`-O2 -s` |
| 签名/验签 | `osslsigncode 2.8` + OpenSSL 3.0.13；自签 RSA-2048、`extendedKeyUsage=codeSigning` 证书；验签用 `-CAfile` |
| 运行级冒烟 | 本地解包的 Wine 9.0（Ubuntu `9.0~repack-4build3`）+ 用 `vendor/zlib` 源码交叉构建的 `zlib1.dll` |
| 分析脚本 | `analysis/scripts/peinfo.py`（纯标准库 PE 结构/标志/目录/GuardFlags/CET/证书解析）、`analysis/scripts/make_flag_samples.py`（构造 CFG/CET/FORCE_INTEGRITY 标记样本） |
| 样本与产物 | `analysis/samples/`、`analysis/work/`（均为本次实验的小型 PE 与证书） |

最小测试程序（`analysis/samples/hello/hello.c`）仅 `printf("hello upx mitigation test\n"); return 0;`，编译出的 x64 基线样本 `hello_x64_stripped.exe`（39,424 字节）头标志为 `DllCharacteristics=0x0160`（`NX_COMPAT|DYNAMIC_BASE|HIGH_ENTROPY_VA`）、`ImageBase=0x140000000`、10 个节、含 `.reloc` 与 TLS 目录、无 CFG/LoadConfig/CET/签名；x86 基线为 `0x0140`（`NX_COMPAT|DYNAMIC_BASE`，`ImageBase=0x400000`）。

> **证据边界**：头部/目录/签名/字节一致性是精确的二进制与密码学观察；Wine 运行只证明"UPX stub 解壳—重建 PE—跳转原入口"功能链可用。Wine 不实现 Windows 加载器/内核的 CFG、CET、ASLR 策略强制与 Authenticode 信任链，因此"真实 Windows 上缓解策略如何强制执行"一节的判断来自源码语义与 PE/Windows 机制，未在真机 Windows 上测量。

---

## 2. UPX 加壳的工作模型（理解后续取舍的基础）

打包时 UPX **不修改原文件的节布局后原地压缩**，而是构造一个全新的 PE（`src/pefile.cpp:2741-2898`）：

- 新头 `oh` 由原头 `ih` 整体拷贝而来（`memcpy(&oh, &ih, sizeof_oh)`，`src/pefile.cpp:2742`），所以原 `DllCharacteristics` 等字段**默认被继承**；但随后 UPX 会按规则改写字段、清零/重建数据目录。
- 输出固定 2~4 个节（`src/pefile.cpp:2701-2703, 2831-2884`）：
  - `UPX0`：RVA 从原第一个节 `rvamin` 开始，`rawsize=0`（加载时零页/BSS 性质），标志 `IMAGE_SCN_CNT_UNINITIALIZED_DATA|MEM_READ|MEM_WRITE|MEM_EXECUTE` = **`0xE0000080`**——这是运行时解压目标；
  - `UPX1`：含 ident/UPX 头、压缩数据、解压 stub、TLS、LoadConfig、CET 调试项，标志 `0xE0000040`（**RWX**）；
  - `UPX2`（或复用 `.rsrc` 名）：未压缩的重建数据（新导入表、stub 重定位、导出、资源），标志 `0xC0000040`（RW，不可执行）；
  - WinCE/纯资源场景另有 `.rsrc` 节。
- 入口 `oh.entry = upxsection` 指向 UPX stub（`src/pefile.cpp:2745`）；`oh.chksum = 0`（`src/pefile.cpp:2747`）。
- 原镜像的虚拟布局（各节 RVA、原始重定位、导入、资源、TLS）被压缩进 `UPX1`，并在 `extra_info` 中保存重建所需的原始头/节表/预处理元数据（`src/pefile.cpp:2600-2656`）。运行时 stub 解压到 `UPX0`（其 RVA 区间与原镜像一致），自行应用**原始重定位**、重建导入、处理 TLS 回调，最后跳到 `original_entry`。
- 原文件中最后一个原始节之后的尾随数据被计为 **overlay**（`src/pefile.cpp:2518-2522, 2406-2411`），默认 `--overlay=copy` 原样追加到加壳文件末尾（`packer.cpp:431-469`；默认值设定 `src/main.cpp:181-185`、`src/options.cpp:54`）。**Authenticode 证书表（数据目录[4] 的 `VirtualAddress` 是文件偏移而非 RVA，`src/pefile.h:242`）在典型签名 PE 上恰好位于最后一节原始数据之后，因此被当作 overlay 处理。**

关键架构事实：**加壳产物是一个独立的新 PE，Windows 加载器对它施加策略；压缩流内的原始 PE 及其缓解元数据在加壳运行期间不被加载器读取。** 这决定了下面每一项的责任边界。

---

## 3. 逐项机制：声明、实际与责任边界

### 3.1 总览实测矩阵

对本研究样本的实测（`analysis/scripts/peinfo.py` 解析）：

| 样本/操作 | 文件大小 | `DllCharacteristics` | 关键目录/元数据 | 外部验证 |
|---|---|---|---|---|
| x64 基线（mingw，未签） | 39,424 | `0x0160` = HE\|ASLR\|NX | 有 BASERELOC/TLS；无 CFG/LC/CET/SEC | — |
| 默认加壳 x64 | 22,016（55.8%） | `0x0160` **不变** | UPX0/1=RWX；新 IMPORT/BASERELOC(20B)/TLS；无 SEC | Wine 运行输出正确 |
| x64 基线 + 真实签名 | 41,056 | `0x0160` | SECURITY @`0x9a00`=1632B PKCS#7 | `osslsigncode verify` OK |
| 签名样本**默认加壳** | 23,648 | `0x0160` | SECURITY 目录=0；尾部 1632B 与原证书**逐字节相同** | 加壳产物 `No signature found`；Wine 运行 OK |
| 上述产物普通 `-d` | 41,056 | `0x0160` | SECURITY 目录项=(0,0)；证书字节回尾；CheckSum=0；IAT 目录清零；导入表重建 | `No signature found`；手工补目录项后摘要 **MISMATCH**；Wine 运行 OK |
| 签名样本 `--exact` 加壳 | 24,160 | `0x0160` | 原始头/间隙原样保存 | 加壳产物仍 `No signature found` |
| exact 产物 `-d` | 41,056 | `0x0160` | — | **`cmp` 与原签名文件逐字节相同；`osslsigncode verify` OK** |
| CFG 样本（构造，`0x4160`，LC GuardFlags=`0x500`）默认加壳 | — | — | — | **拒绝**：`GUARD_CF enabled PE files are not supported (use --force to disable)`，rc=1 |
| CFG 样本 `--force` 加壳 | 21,504 | `0x0160`（GUARD_CF 已清） | 携带的 LoadConfig GuardFlags=**`0x800`** | Wine 运行 OK |
| force-CFG 产物普通 `-d` | 39,936 | `0x0160`（降级固化） | GuardFlags=`0x800` | — |
| CFG 样本 `--exact --force` + `-d` | 39,936 | `0x4160`（GUARD_CF 恢复） | GuardFlags=`0x500` 恢复 | **与原 CFG 样本逐字节相同** |
| CET 样本（Debug type20，字=1）默认加壳 | 21,504 | `0x0160` | 产物中重建 DEBUG(28B) 与 CET 字=`1` | Wine 运行 OK |
| FORCE_INTEGRITY 样本（`0x1e0`）默认加壳 | — | — | — | **拒绝**：`image forces integrity check (use --force to remove)` |
| FORCE_INTEGRITY 样本 `--force` | — | `0x0160`（位已清） | — | 打包成功 |
| x64 ASLR 样本 `--strip-relocs=1`（无 force） | — | — | — | **拒绝**：`--strip-relocs is not allowed with ASLR (use with --force to remove)` |
| x64 ASLR 样本 `--force --strip-relocs=1` | — | `0x0100`（**仅 NX**，ASLR/HE 被清） | FileCharacteristics 增 `RELOCS_STRIPPED`；无 BASERELOC 目录 | — |
| x86 基线（`0x0140`）默认加壳 | 22,016 | `0x0140` **不变** | BASERELOC(32B，含 i386 stub 重定位) | （x86 未在 Wine64 下运行） |
| 签名样本 `--overlay=skip` | — | — | — | **拒绝**：`file has overlay -- skipped; try '--overlay=copy'` |
| 对**加壳产物重新签名** | 23,648 | `0x0160` 不变 | 新 SECURITY @`0x5600`=1632B | `osslsigncode verify` OK；Wine 运行 OK |

### 3.2 DEP/NX：声明保留，但 RWX 解壳布局是结构性取舍

- `NX_COMPAT` 位在 `oh = ih` 拷贝后从未被 UPX 清除（全树 grep 无任何对 `IMAGE_DLLCHARACTERISTICS_NX_COMPAT` 的写操作）。实验中所有 x64/x86 加壳产物均保留该位。因此在默认 Windows DEP 策略下，加壳进程的 DEP 是开启的；UPX 节通过显式 `IMAGE_SCN_MEM_EXECUTE` 标志保证 stub 与解压代码可执行，其余节（`UPX2` 等）不可执行——**没有直接破坏 NX**。
- 但解压目标 `UPX0` 与 stub 所在 `UPX1` 的节标志同时含 `MEM_WRITE|MEM_EXECUTE`（源码 `src/pefile.cpp:2865-2868`；实测 `0xE0000080/0xE0000040`），即加载器直接把解壳页映射为 **RWX**。这是所有"运行时自解压"壳的通用模式，与 W^X / 动态代码禁止策略（Windows Exploit Protection 的 Arbitrary Code Guard、WDAC/CIG 等）相悖：在对该镜像启用"禁止动态代码"类缓解的机器上，加壳产物可能被策略阻止或触发 EDR 告警。
- 源码中 `use_dep_hack`/`PEDEPHAK` 机制（默认对非 EFI 开启，`src/pefile.cpp:116, 3508, 3575`；loader 段 `src/p_w32pe_i386.cpp:127-128`、`src/p_w64pe_amd64.cpp:130-131`）注释明确说明：MSVCRT80 运行时会检查 PE 头中节的读写标志，UPX 因而在运行时用 `VirtualProtect` 临时把 PE 头所在页改为可写、清掉 `UPX0/UPX1` 的 `IMAGE_SCN_MEM_WRITE` 后再恢复只读（`src/p_w32pe_i386.cpp:168-196`，`VirtualProtect` 地址符号 `:194-195`；amd64 对应 `src/p_w64pe_amd64.cpp:173-200`）。这证明 UPX 确实在运行时主动 manipulate 页保护与头部可见性——它绕过的是 CRT 的自检，而非 OS 的 NX，但属于"加壳改变运行时保护形态"的一部分。
- **一致性判定**：头部声明的 NX 与 OS 实际 DEP 策略一致；但"该镜像符合现代内存保护意图（不可写即不可执行）"这一更广义的承诺不成立，且 UPX 不提供把解压页在解压后切换为 RX 的选项（节标志在映射时即为 RWX）。
- **责任边界**：UPX 无法在"单遍解压到自有节"的架构下避免 RWX；发布者应在目标缓解策略组合下测试，必要时对严格环境放弃加壳或改用支持 VirtualProtect 后收权的壳方案。

### 3.3 ASLR 与重定位：默认完整保留，强制剥重定位是显式降级

默认值不是帮助文本所暗示的"剥重定位=默认"。`Options::reset()` 中 `strip_relocs = -1`（`src/options.cpp:85`），`--strip-relocs=1/0` 才显式赋值（`src/main.cpp:789-794`；帮助文本 `src/help.cpp:400-401` 与 `doc/upx.pod:938-946` 把 `=1` 标为 `[DEFAULT]`，与代码的自动逻辑存在表述偏差）。自动决策在 `PeFile::handleStripRelocs()`（`src/pefile.cpp:2319-2348`）：

```cpp
if (opt->win32_pe.strip_relocs < 0) {
    if (isdll || isefi || dllflags & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)
        opt->win32_pe.strip_relocs = false;          // DLL/EFI/ASLR 图像：保留重定位
    else
        opt->win32_pe.strip_relocs = ih_imagebase >= default_imagebase; // 经典固定基址 EXE：自动剥
}
```

- 对现代 mingw/MSVC 生成的带 `DYNAMIC_BASE` 的 EXE（本研究 x64=`0x0160`、x86=`0x0140` 均含该位），自动选择**保留**重定位，`DYNAMIC_BASE/HIGH_ENTROPY_VA` 位随 `oh` 继承，实测加壳产物标志不变且仍含 BASERELOC 目录（x64 20B、x86 32B）。
- stub 的位置无关性：amd64 与 arm64 构造函数明确 `use_stub_relocs = false`（`src/p_w64pe_amd64.cpp:50`、`src/p_w64pe_arm64.cpp:48`），stub 用 RIP 相对/差值寻址；i386 默认 `use_stub_relocs = true`（`src/pefile.h:215`、`src/pefile.cpp:118`），loader 在 `PESOCREL`（带一条 `HIGHLOW` stub 重定位，`src/p_w32pe_i386.cpp:103, 240-244`）与 `PESOCPIC` 间选择。输出重定位目录是否生成还取决于 TLS/LoadConfig 需求（`has_oxrelocs`，`src/pefile.cpp:2698-2701`）。
- 原始镜像的重定位表被压缩保存（`processRelocs()`，`src/pefile.cpp:2558`），运行时由 stub 的 `PERELOC*` 段按实际加载基址差值（符号 `reloc_delt` 等，`src/p_w32pe_i386.cpp:197`、`src/p_w64pe_amd64.cpp:201`）重新应用到解压后的镜像。因此 ASLR 对"加壳映像基址随机化 + 解压镜像正确重定位"是端到端成立的；Wine 运行成功与 `upx -t` 通过佐证了重定位链。
- **降级路径（必须显式）**：当 `strip_relocs` 为真且镜像含 `DYNAMIC_BASE` 时，无 `--force` 直接报错（`src/pefile.cpp:2337-2339`，实验复现）；有 `--force` 则执行：

  ```cpp
  dllflags ^= IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE;          // 清 0x40
  dllflags &= ~IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA;      // 清 0x20
  ```
  （`src/pefile.cpp:2330-2336`），并返回 `IMAGE_FILE_RELOCS_STRIPPED`（`:2344`），输出头在 `src/pefile.cpp:2897-2898` 再置该文件标志、stub 重定位数据被丢弃（`callProcessStubRelocs` 中 `soxrelocs=0`，`src/pefile.cpp:2451-2454`）。实测产物 `DllCharacteristics=0x0100`（仅剩 NX）、文件标志 `0x022f` 含 `RELOCS_STRIPPED`、无重定位目录——即**加壳产物显式放弃 ASLR、按偏好基址加载**（x64 偏好 `0x140000000`）。这是用可移植性/安全性换体积的显式交易，且位与实际加载方式一致（不会"声明 ASLR 却无重定位"）。
- 对**本来就没有 ASLR** 的经典 32 位 EXE（`ImageBase=0x400000`），自动模式可能剥重定位以缩小体积（文档 `doc/upx.pod:938-946` 说明仅适用于基址 ≥ `0x400000`、且不支持 Win32s）；这没有移除任何已存在的 ASLR 机制，但使产物失去基址冲突时的重定位能力。需要保守兼容时应显式 `--strip-relocs=0`。
- **责任边界**：UPX 保证"保留的位有对应运行时支撑（PIC stub + 重定位链）"；是否接受固定基址/剥重定位是发布者的兼容性决策；OS 按产物头执行随机化。

### 3.4 CFG：默认拒绝是安全闸门，`--force` 是显式、彻底、可被解包固化的降级

这是"声明保护 vs 实际保护"取舍中最关键的一项。源码逻辑（`src/pefile.cpp:2524-2542`）：

```cpp
if (ih.dllflags & IMAGE_DLLCHARACTERISTICS_GUARD_CF) {
    if (opt->force) {
        const unsigned gfpos = 14 * sizeof(ih.imagebase) + 6 * sizeof(LE32) + 4 * sizeof(LE16);
        if (lcaddr && lcsize >= gfpos + sizeof(LE32)) {
            if (opt->exact) packed_guard_flags_offset = gfpos;   // exact：只改输出副本
            else set_le32(ibuf.subref(... lcaddr + gfpos ...), 0x00000800); // 非 exact：改镜像内 LoadConfig
        }
        ih.dllflags ^= IMAGE_DLLCHARACTERISTICS_GUARD_CF;       // 清 DllCharacteristics 的 CFG 位
    } else
        throwCantPack("GUARD_CF enabled PE files are not supported (use --force to disable)");
}
```

- **为什么不能"保留 CFG 加壳"**：CFG 的启用由加载器在映像映射后、入口执行前，依据加壳产物头的 `GUARD_CF` 位与 LoadConfig 的 `GuardFlags`/`GuardCFFunctionTable`/检查函数指针建立合法间接调用位图。而 CFG 元数据描述的函数表位于**原始** `.rdata`/`.text` 区域，这些内容在加壳产物里被压缩在 `UPX1`，对应的 `UPX0` 解压目标在加载器读取时是 `rawsize=0` 的零页。若仅保留标志，加载器会基于空/陈旧函数表初始化 CFG，UPX stub 末尾对解压后入口的间接跳转（`PEDOJUMP`）以及 stub 内的计算跳转将触发 CFG fast-fail（`STATUS_STACK_BUFFER_OVERRUN`）。项目测试夹具的注释也点出了元数据一致性要求："The loader rejects CF_INSTRUMENTED unless there is a check-function pointer to patch."（`misc/testsuite/pe_exact_fixture.cpp:172`）。
- **默认行为=拒绝**：实验中构造的 CFG 样本（`DllCharacteristics=0x4160`、LoadConfig `GuardFlags=0x500`）被拒，rc=1，无输出；项目 CTest 明确断言不带 `--force` 的 `--exact` 打包也必须匹配该报错（`misc/cmake/pe_exact_test.cmake:87-90`）。这意味着 UPX **不会在用户不知情时悄悄关掉 CFG**——拒绝信息直接点名机制与逃生选项。
- **`--force` 后的降级是双重、一致的**：实测 `cfg.force.exe` 头部 `DllCharacteristics=0x0160`（`GUARD_CF` 位消失，ASLR/NX/HE 保留）；被搬运到 `UPX1` 的 LoadConfig（目录[10]仍在，size=256）中 `GuardFlags` 被改写为 **`0x00000800`**（`IMAGE_GUARD_SECURITY_COOKIE_UNUSED`，`CF_INSTRUMENTED/CF_FUNCTION_TABLE_PRESENT/RF_*` 等全部清零；位定义见 `src/pefile.h` 与 `peinfo.py` 的 `GUARD_BITS`）。exact 模式下改写落在输出 LoadConfig 副本（`src/pefile.cpp:2552-2555`），非 exact 模式直接改写待压缩镜像。加载器因此不会为该进程初始化 CFG，stub 到解压代码的跳转不受 CFG 约束——**产物的声明（无 CFG）与运行时（无 CFG 强制）一致，但这是安全机制被显式移除后的一致**。该产物在 Wine 下运行正常（Wine 本身不强制 CFG，仅证明功能）。
- **降级在普通解包后固化**：对 `cfg.force.exe` 执行默认 `-d`，得到的文件 `DllCharacteristics=0x0160`、LoadConfig `GuardFlags=0x800`（实验 `cfg.force.unpacked.exe`）。原因是打包时存入 `extra_info` 的原始头是**已被改写的 `ih`**（`src/pefile.cpp:2613` 在 CFG 清位之后拷贝），且非 exact 路径压缩的镜像里 GuardFlags 已被改。即"force 加壳 → 普通脱壳"不会还原 CFG。
- **`--exact --force` 的特殊性**：exact 模式把**输入文件的原始头字节**（含 `0x4160` 与 `0x500`）原样存入（`src/pefile.cpp:2608-2611`），并保留原始节间隙；实测 `--exact --force` 加壳产物本身仍是降级态（`0x0160/0x800`），但其 `-d` 产物与原始 CFG 样本 **cmp 逐字节相同**（恢复 `0x4160/0x500`）。项目的 guard-cf 往返测试正是 `upx --exact --force` 打包后 `compare_files` 比对（`misc/cmake/pe_exact_test.cmake:83-91`）。
- **责任边界**：UPX 把"是否接受 CFG 失效"的决定权交给 `--force`，并让结果在二进制上可核验；发布者使用 `--force` 即承担该缓解缺失的风险，应在发布说明中披露并（若原有签名）重新签名。

### 3.5 CET：标记被保留/重建，但 UPX 不担保代码合规

- 现代 MSVC/MinGW 可在 Debug 目录中放 `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS`（类型 20）项，其 4 字节载荷的 bit0 `IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT=0x1` 表示镜像声明兼容 Intel CET（影子栈/间接分支跟踪）。
- UPX 在 `stripDebug()` 中识别该条目：若载荷含 CET 位，保存该 DebugDir（exact 模式复制到 `dbgCET_storage`，否则指向输入缓冲）（`src/pefile.cpp:2223-2236`）；写输出时在 `UPX1` 末尾重新写出一个 Debug 目录项和一个值为 `IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT` 的新字（`src/pefile.cpp:2927-2939`），并把数据目录[6]指向它（`:2774-2781`）。实验中 `cet_x64.exe`（人工构造的 type20/字=1）默认加壳成功，产物中可解析到重建的 DEBUG 目录与 `CET_COMPAT=True` 的字。
- 与 CFG 不同，CET 标记**不阻断打包、也不被清除**——这是"可保留机制"。但要注意：该位只是兼容性声明；CET 的实际强制需要硬件/OS 策略开启，且所有间接跳转目标（含 UPX stub 的计算跳转与解压后原始代码）需以 `ENDBR64/ENDBR32` 开头。UPX 源码中没有对 stub blob 或解压代码做 ENDBR 校验/修补（stub 是 `src/stub/*.h` 预编译 blob）。因此严谨表述是：**UPX 保留了 CET 声明，运行时是否真正获得 CET 保护取决于 stub 工具链与原始代码的 CET 编译合规性及目标机器策略**；对 CET 要求严格的发布应在真机 Win11 + CET 策略下验证。

### 3.6 FORCE_INTEGRITY：同样的拒绝/显式清除模式

`IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY (0x80)` 要求加载器对映像做完整性校验（常见于驱动/强签名场景）。UPX 逻辑（`src/pefile.cpp:2483-2488`）：默认拒绝并提示 `image forces integrity check (use --force to remove)`；`--force` 时清位。实验 `forceint_x64.exe`（`0x1e0`）复现了拒绝与清位（产物回到 `0x0160`）。该机制与签名/代码完整性策略强相关，发布者不应在未评估驱动/CI 策略影响时用 `--force` 移除。

### 3.7 Authenticode 签名：无条件切断，且默认无风险提示

这是对"签名信任"影响最直接的一项，源码行为没有任何选项分支：

```cpp
// remove certificate directory entry
if (IDSIZE(PEDIR_SECURITY))
    IDSIZE(PEDIR_SECURITY) = IDADDR(PEDIR_SECURITY) = 0;   // src/pefile.cpp:2491-2493
```

- 该清零发生在 `oh = ih` 拷贝之前，所以**所有** PE 变体（i386/amd64/arm64/WinCE/EFI）的加壳产物都没有 Security 数据目录；本研究对真实签名样本的验证：加壳产物 `osslsigncode verify` → `No signature found / Unable to extract existing signature / Failed`。
- UPX **没有**检测到签名后输出专门警告。以 `-i`（info_mode，`src/msg.cpp:190-201`；注意 `-v` 只调 verbose，`-i` 才开 info）运行签名样本，只能看到 `Found overlay: 1632 bytes` 与 `Copying overlay: 1632 bytes`（`packer.cpp:436, 452`），全文无 sign/certificate/Authenticode 字样的提示（全树 grep 仅命中目录枚举注释与这处清零）。也就是说，使用者若不了解 PE 签名机制，很容易以为"证书字节还在文件里=签名还在"。
- 证书字节的存活是 overlay 机制的副作用：默认 `--overlay=copy` 把 1632 字节 PKCS#7 证书表原样复制到加壳文件尾（实验证明与原证书 blob **逐字节相同**）；`--overlay=skip` 则在检测到 overlay 时直接拒绝（`packer.cpp:437-438`，实验复现 `OverlayException`）；`--overlay=strip` 丢弃尾随数据（此时证书字节也被去除）。但无论 copy 还是 strip，**加壳产物的签名信任都已不存在**——copy 只保留了无目录指向的字节。
- **重建信任的正确路径是对加壳产物重新签名**：实验中用同一证书对 `hello_x64.upx.exe` 执行 `osslsigncode sign`，新签名写入新的 Security 目录（@文件偏移 22016=`0x5600`，1632B），`osslsigncode verify -CAfile ...` 返回 `Signature verification: ok / Number of verified signatures: 1 / Succeeded`，且加壳产物的缓解位 `0x0160` 不变、Wine 运行正常。这一步产生的是**覆盖加壳字节的新信任绑定**，需要签名者私钥，属于发布者的新证明行为（应加时间戳以应对证书过期）。

### 3.8 被主动保留/重建的兼容性与安全相关结构

- **Manifest（UAC/兼容性）**：`Options::reset()` 中 `compress_rt[24] = false; // 24 == RT_MANIFEST`（`src/options.cpp:84`），即默认不压缩清单资源；资源经 `Resource` 处理后放入 `.rsrc`/UPX 节并重建资源目录（`processResources(&res)` 调用在 `src/pefile.cpp:2556`，目录回填在 `callProcessResources` `src/pefile.cpp:2458-2464`）。实测 `-i` 输出资源流程正常。这保证 `requestedExecutionLevel`（asInvoker/requireAdministrator）、DPI/兼容性声明不被压缩破坏——对签名后的 UAC 信任链尤其重要。
- **TLS**：`processTls()` 两遍处理（`src/pefile.cpp:2550, 2761-2767`），重建 TLS 目录并生成加载器重定位；对 DLL 与 exact EXE 保留加载器分配的 TLS 索引（`src/pefile.cpp:2682-2686`、`p_w64pe_amd64.cpp:84-87`）；支持 TLS 回调安装（`PETLSC/PETLSC2`）。测试样本含 2 个 TLS 回调时 info 输出 `TLS: 2 callback(s) found, adding TLS callback handler`。
- **导入/导出/重定位/资源**：全部预处理并在解包时重建（`rebuildImports/rebuildRelocs/rebuildExports/rebuildResources`，`src/pefile.cpp:3319-3336`）；导出节默认对 EXE 压缩、DLL 永不压缩（`src/pefile.cpp:2798-2801`、`doc/upx.pod:900-908`）。
- **x64 异常目录**：`EXCEPTION` 数据目录随 `oh` 继承（UPX 只显式清零 DEBUG/IAT/BOUND_IMPORT，`src/pefile.cpp:2750-2755`），其 RVA 仍指向原 `.pdata` 所在的 `UPX0` 区间；解压后该 RVA 处即原始 `.pdata`。运行期异常展开依赖这一布局一致性；本研究样本无异常路径，Wine 冒烟通过但未专门验证展开。

### 3.9 "UPX 加壳"本身不是漏洞缓解，反而是检测面变量

- UPX 的目标是体积/加载带宽，不提供任何反调试、完整性校验或抗分析保护（源码中没有这类功能；`UPX0` 解压后即明文镜像）。它在安全语境中的实际效应是**双面的**：
  - 正面：压缩使静态特征变化、提高了简单静态扫描的门槛（这也是恶意软件滥用 UPX 的原因）；
  - 负面：UPX 是最知名的壳之一，UPX 节名（`UPX0/UPX1/UPX2`）、固定 stub 模式与 RWX 解压行为是 Defender/EDR 的常见启发式/规则信号；加壳可能导致 SmartScreen 信誉、AV 误报或企业应用控制策略拦截。源码自身也反复出现安全告警文案：入口 RVA 小于首节时 `run a virus scanner on this file!`（`src/pefile.cpp:2308-2309`）；解包时发现结构异常抛 `file is modified/hacked/protected; take care!!!`（`src/pefile.cpp:3430-3453`）；版本不符抛 `program has been modified; run a virus checker!`（`src/pefile.cpp:121-127`、`src/packer.cpp:139-147`）。
- 因此"加壳后声明的保护"只能指 PE 头中的系统缓解位；**不能把"被 UPX 压缩/加壳"理解为获得了任何额外防护**。

---

## 4. 脱壳可恢复程度：三层恢复模型与签名信任的不可混同

### 4.1 第一层：`upx -t` 与默认 `-d` 的功能恢复（高可信、非字节一致）

- `upx -t` 对加壳文件做完整解压缩校验（本研究对默认加壳与签名加壳产物均 `Tested 1 file` 通过）。
- `upx -d -o out packed.exe` 走 `PeFile::unpack0()`：读取 pack header 与 extra_info，解压、反 filter，恢复原始头与节表，重建导入/重定位/TLS/导出/资源，按原始节布局写出，并 `copyOverlay()` 把加壳文件尾部的 overlay 复制回解包产物（`src/pefile.cpp:3356-3402`）。
- 实测普通解包产物可在 Wine 下运行并输出正确结果；对签名样本解包后文件大小与原文件相同（41,056），证书 overlay 1632 字节回到尾部且与原证书一致。
- 但它**不是原文件的字节副本**，差异来源在源码中可定位：
  1. 存入 extra_info 的头是打包期的 `ih`：Security 目录已清零（`src/pefile.cpp:2492-2493` 先于 `:2613` 的拷贝）；若用过 `--force`，CFG/FORCE_INTEGRITY/ASLR 位的清除也在其中。
  2. 解包写出前对非 exact 模式再次 `oh.chksum = 0`、清零 IAT 与 BOUND_IMPORT 目录（`src/pefile.cpp:3343-3353`）——Authenticode 哈希虽排除 CheckSum 与 Security 目录项，但**不排除**可选头其余字段与节内容。
  3. 导入表是根据预处理信息**重建**的（`rebuildImports`，`src/pefile.cpp:3319`），thunk/描述符布局与原始链接器产物不同。本研究字节级 diff：与原签名文件共 55 个差异区间，首个在 `0xD8`（CheckSum `0x16e90→0`），`0x128` 为 Security 目录项清零，`0x168` 为 IAT 目录清零，`0x8c00–0x9044`（`.idata` 导入区）有数十处 2 字节级重建差异。
  4. 节数据本身经无损压缩+反 filter，内容正确；写出时按 `ALIGN_UP(SizeOfRawData, filealign)` 连续布局（`src/pefile.cpp:3375-3380`），对连续布局的正常 PE 与原 raw 布局一致。

### 4.2 第二层：`--exact` 的字节级恢复（完整恢复，有前提）

- `--exact`（`src/main.cpp:583-585`；文档 `doc/upx.pod:860-870`）的目标是"every byte needs to be restored"：打包时把**输入文件的原始 PE 头与节表字节**直接读入 extra_info（`src/pefile.cpp:2608-2611`），记录节间原始间隙（`exact_gap_size`/`PeExactTrailer`，`:2634-2653`），解包时按原始 `rawdataptr` 与间隙逐段还原（`src/pefile.cpp:3381-3399`），overlay 同样复制。
- 约束（代码与文档/测试一致）：不能与 `--overlay=strip`、`--strip-relocs>0` 同用（`src/main.cpp:187-188`）；不支持 EFI/WinCE ARM、无 raw-backed 节、重叠 raw/虚拟节、raw 超出对齐虚拟尾等（`doc/upx.pod:868-870`；`throwCantPackExact()` 见 `src/except.cpp:87`；测试 `misc/cmake/pe_exact_test.cmake:93-125`）；体积略大于普通加壳（本研究签名样本 24,160 vs 23,648）；旧版 UPX 可能拒绝 exact 产物（`doc/upx.pod:864-865`）。
- 项目 CI 对 dll/gap/empty/zero-gap/unordered/**overlay**/**cet**/guard-cf(`--force`)/tls 等变体做 `--exact` 往返并用 `cmake -E compare_files` 断言输入与解包逐字节相同（`misc/cmake/pe_exact_test.cmake:6-37, 50-63, 83-91`）。
- 本研究独立复现了最关键的信任语义：**带真实 Authenticode 签名的样本经 `--exact` 加壳→`-d` 后，`cmp` 与原文件逐字节相同，`osslsigncode verify -CAfile` 验签成功**。这说明字节完整恢复时，签名绑定自然恢复——因为 Authenticode 哈希覆盖的所有字节（含头部缓解位、导入表、节内容）与证书表偏移都回到了原值。
- 但必须强调：**exact 加壳产物本身仍然是无签名的新 PE**（实测 exact-packed 文件 `No signature found`，因为写出的 `oh` 仍来自被清零 Security 目录的 `ih`）。`--exact` 保证的是"可无损还原到带签名的原文件"，不是"发布的加壳文件带签名"。

### 4.3 第三层：篡改/非 UPX 产物与第三方脱壳的可恢复性

- `canUnpack0()` 识别 `UPX!` 节名与 pack header（含旧版本回退查找，`src/pefile.cpp:3416-3425`）；对节结构可疑但找不到有效头的文件，会在入口附近搜索经典 UPX 解压魔数（`8b 1e 83 ee fc 11 db`）并给出 `file is modified/hacked/protected; take care!!!` 或 `...possibly modified/hacked/protected...`（`:3430-3453`）。
- pack header 带版本号，版本不匹配直接拒绝并提示可能被修改（`src/pefile.cpp:121-127`）；被第三方工具改过的 UPX 壳、或二次加壳/保护的文件，UPX 自身不保证可脱。
- 对"第三方通用脱壳/内存转储"而言：运行时 stub 最终在 `UPX0` 还原原始镜像，但该镜像在内存中是按 RVA 展开的映像而非带完整 PE 头映射的独立模块，且 UPX 重建过导入；内存转储后通常还需修复 IAT/重定位/节对齐，恢复程度取决于具体版本与篡改。这超出 UPX 承诺，本研究未涉及。

### 4.4 为什么"字节恢复"不能等同于"签名信任恢复"（实测链）

Authenticode 签名是对 PE 中除 `CheckSum` 字段、Security 数据目录项、证书表本身之外的字节按规定规则计算的摘要，并用证书私钥签名；验签时重新计算摘要与签名比对。本研究的三步实验把两者的关系钉死：

1. **默认加壳**：新 PE 哈希全新且 Security 目录被清零 → 旧签名对加壳产物无意义（`No signature found`）。证书字节虽作为 overlay 存活，却没有目录项指向它。
2. **默认解包 + 手工补回 Security 目录项**（把 `0x128` 处目录恢复为 `(0x9a00, 1632)`，证书 blob 本就在 `0x9a00`）：`osslsigncode` 正确解析了证书，但输出 `Calculated message digest : 26AA…8C1B5 MISMATCH!!!` 与 `Signature verification: failed`。原因是默认解包重建的 CheckSum（虽不参与哈希）、IAT 目录（该 8 字节目录项属于可选头、参与哈希）、以及重建后的 `.idata` 导入字节都改变了被哈希内容。**即使把证书和目录指针都拼回去，签名信任也无法重建。**
3. **`--exact` 往返**：所有被哈希字节与证书表位置逐字节复原 → 同一证书的签名验证通过。

由此得到不可绕过的结论：

> **脱壳恢复的是代码字节与运行功能；签名信任绑定的是"某一精确 PE 字节序列 + 证书链"。** 默认 `-d` 产出的是一个功能等价但哈希不同的重建 PE，原签名永远不能对它生效；只有字节级一致的恢复（`--exact` 往返或直接保留原始文件）才能让原签名重新有效。任何"UPX 脱壳后签名还在"的说法，若没有逐字节一致性（或重新签名）的证据，都不成立。

---

## 5. 兼顾旧文件兼容与风险告知的策略建议

### 5.1 推荐的发布流水线（把取舍固化为流程）

```
原始 PE（保留归档 + SHA-256 + 签名/证书信息）
   │
   ├─ 1. 用固定版本 UPX 默认加壳（普通文件不加 --force）
   │      upx --best --lzma -o dist/app.exe app.exe
   │
   ├─ 2. 产物门禁（analysis/scripts/peinfo.py 或 objdump -p）：
   │      • DllCharacteristics 符合预期（现代 x64 应为 0x160 系：NX+ASLR+HE）
   │      • 未授权降级构建中 GUARD_CF 必须仍在；若用了 --force，
   │        必须确认位已清且 LoadConfig GuardFlags=0x800（与评审记录一致）
   │      • 重签前 SECURITY 目录应为 0（加壳必然结果）
   │      • upx -t 通过；Wine/目标 Windows 冒烟运行
   │
   ├─ 3. 对【加壳产物】重新签名（带时间戳）：
   │      osslsigncode sign -certs cert.pem -key key.pem -t http://tsa... \
   │          -in dist/app.exe -out dist/app.signed.exe
   │      osslsigncode verify -CAfile chain.pem dist/app.signed.exe
   │      （Windows 上用 sigcheck/ Get-AuthenticodeSignature 复核）
   │
   └─ 4. 发布披露 + 哈希 + 在启用 CFG/CET/ASLR/ACG 与 EDR 的测试机验证
```

要点：

- **签名顺序永远是"先加壳、后签名"**。对加壳产物的新签名覆盖实际分发字节，`DllCharacteristics`（含任何经批准的降级）就是签名时的头部状态；签名后不要再用 UPX 处理该文件（否则目录再次被剥）。
- 若业务要求"分发的文件日后能还原成带原签名的原始程序"，则：归档未加壳原始文件（最稳妥），或对发布构建额外保留一份 `--exact` 加壳产物与对应 UPX 版本/命令行；需要时 `upx -d` 得到字节一致、原签名有效的文件。不要依赖默认 `-d` 来恢复签名。
- `--force` 应被视为**需要审批的安全降级开关**，而不是常规打包参数：它除了清除 CFG/FORCE_INTEGRITY/ASLR 位外，还会绕过一系列结构安全检查（`needForceOption()` 异常头字段，`src/pefile.cpp:2480-2481`；可写共享节 `:2423-2426`；节间多余数据 `:2427-2428`；数据目录[15] 疑似壳/保护 `:2305-2306`）。CI 中应禁止裸用 `--force`，或把其使用限定在可解释的白名单场景并自动生成标志位对比报告。

### 5.2 按机制的决策建议

| 场景 | 建议 |
|---|---|
| 普通内部工具、无 CFG/FORCE_INTEGRITY、含 NX+ASLR | 默认加壳即可：NX/ASLR/HE/Manifest/TLS 均保留；加壳后重签 |
| 含 `GUARD_CF` 的现代 MSVC/clang 程序 | **优先不加壳**（UPX 默认拒绝是正确的安全姿态）。若体积收益必要：书面接受 CFG 失效 → `--force` → 核验产物 `GUARD_CF=0、GuardFlags=0x800` → 重签 → 在开启 CFG 的 Win10/11 上测试稳定性与 EDR；在发布说明披露"本构建未启用 CFG" |
| 含 `FORCE_INTEGRITY`（驱动/CI 强校验） | 不要对驱动类映像加壳；用户态程序若被该位标记，按同上流程显式降级并评估代码完整性策略 |
| 需要 ASLR 的现代 EXE/DLL | 保持默认自动或显式 `--strip-relocs=0`；**不要** `--force --strip-relocs=1`（会清 DYNAMIC_BASE/HE）。仅对确需固定基址、且为无 ASLR 经典程序的旧 32 位文件使用剥重定位 |
| 声明 CET 的程序 | 可默认加壳（标记会保留），但在支持 CET 的 Windows 11 真机验证 stub 与程序的间接分支兼容性；不要假设标记本身等于 CET 已强制 |
| 带 overlay 的文件（安装器、自解压、自带附加数据） | 先确认 overlay 内容：签名证书表可随默认 copy 存活但无信任意义；专有附加数据建议 `--overlay=skip`（让 UPX 拒绝并人工处理）或先剥离；需要搬运且不要求 exact 时用默认 copy 并测试附加数据功能 |
| 需要字节级可复原/原签名继续有效 | 打包时加 `--exact`（接受体积略增与格式限制），并用同一 UPX 版本执行解包；明确 exact 发布产物本身仍需重签才能作为"已签名加壳文件"分发 |
| 已签名的旧版本文件升级打包 | 不要尝试保留旧签名；在构建系统中把"签名"步骤移到 UPX 之后，使用同一代码签名证书（或新证书并完成信誉建立）+ 时间戳 |

### 5.3 旧文件兼容清单

1. **UPX 版本固定**：打包/解包流水线使用同一版本（本分析基于 5.3.2-git）；pack header 有版本校验，`--exact` 产物可能被旧版 UPX 拒绝（`doc/upx.pod:864-865`）。
2. **架构覆盖**：32 位 x86、x64、ARM64（5.3.0 新增 win64/arm64）行为同源于 `pack0`，但 stub 不同（ARM64 还需 `FlushInstructionCache` 保证解压代码 I-cache 一致性，`src/p_w64pe_arm64.cpp:130-138`）；WinCE/EF I 与 exact 有互斥限制。按目标架构分别冒烟。
3. **Windows 版本与缓解策略矩阵**：在 Windows 10（各版本）/Windows 11、开启默认 CFG、CET（如硬件支持）、ASLR/强制重定位、Exploit Protection（ACG/代码完整性）、Defender 与第三方 EDR 的环境运行加壳产物；重点观察 RWX 节是否被 ACG/CIG 拦截、UPX 特征是否触发隔离。
4. **签名与 SmartScreen**：加壳+重签后签名有效，但新证书/新文件哈希的 SmartScreen 信誉需积累；企业环境用 WDAC/AppLocker 时把加壳产物的哈希或签名者纳入策略，避免"UPX 节 + RWX"被规则阻断。
5. **overlay/资源兼容**：含图标/版本信息/类型库依赖 `.rsrc` 起始布局的程序（源码注释提到 oleaut32/explorer 的历史怪异依赖，`src/pefile.cpp:2833-2840`）默认资源处理已兼容；用 `--compress-resources=0` 或 `--keep-resource` 作为回退。
6. **备份与回滚**：UPX 默认不备份（`backup=0`，`src/main.cpp:191-194`）；流水线应在独立输出路径生成（`-o`），保留原始文件与未加壳构建物，便于回退与验签比对。

### 5.4 风险告知应包含的内容（面向用户/审计）

建议在发布说明或安全公告中明确：

- 本程序为减小体积使用 **UPX <版本>** 压缩；本研究最小样本实测体积下降约 41%~46%（输出为原文件的 54%~59%，如 x64 hello 39,424→22,016 字节，输出占 55.8%）；
- 加壳过程**移除了原 Authenticode 签名目录**，发布文件已在加壳后使用 `<证书主题/指纹>` 重新签名并加盖时间戳，可用 `sigcheck`/`osslsigncode` 验证；
- 若构建使用了 `--force`，逐项列出被关闭的缓解机制（例如"本构建因 UPX 不支持 CFG 元数据保留，已显式关闭 Control Flow Guard；`DllCharacteristics=0x0100`"），并给出产物 SHA-256 与 `peinfo`/`objdump -p` 标志快照；
- 加壳运行时存在 RWX 解压页，可能被部分安全软件启发式拦截；如遇误报，提供未加壳版本或按厂商流程提交误报；
- 提供原始未加壳版本的获取渠道与哈希（对安全敏感用户/企业部署）。

### 5.5 对 UPX 工具链本身的改进建议（基于源码观察）

- 在检测到 `PEDIR_SECURITY` 非空时输出显式 `infoWarning`/警告："Authenticode signature will be removed from the packed file; re-sign the output after packing"——当前该事实对用户完全静默（`src/pefile.cpp:2491-2493`）。
- 在 `--help`/手册中更正 `--strip-relocs` 的"[DEFAULT]"表述，说明代码默认是 `-1` 自动（ASLR/DLL/EFI 保留、经典固定基址 EXE 才剥）。
- 可考虑在打包结束时打印"产物缓解标志摘要 + 已降级项"，并在 `--force` 导致安全位清除时给出更醒目的确认/日志（当前拒绝信息好，但 force 成功路径无安全降级汇总）。

---

## 6. 实证复现附录

### 6.1 关键命令（在本仓库根目录）

```bash
# 构建（若尚未构建）
cmake -S . -B build/release -DCMAKE_BUILD_TYPE=Release && cmake --build build/release -j

# PE 标志/目录/GuardFlags/CET/证书解析（纯标准库）
python3 -I analysis/scripts/peinfo.py <pe-file>

# 构造 CFG/CET/FORCE_INTEGRITY 变体（需一个 mingw 构建的 x64 PE 作基线）
python3 -I analysis/scripts/make_flag_samples.py \
    analysis/samples/hello/hello_x64_stripped.exe analysis/samples/flags

# 典型实验
UPX=./build/release/upx
$UPX -o /tmp/packed.exe analysis/samples/hello/hello_x64_stripped.exe
$UPX --force -o /tmp/cfg.force.exe analysis/samples/flags/cfg_x64.exe   # CFG 降级
$UPX --exact -o /tmp/exact.upx.exe analysis/samples/hello/hello_x64_signed.exe
$UPX -d -o /tmp/exact.unpacked.exe /tmp/exact.upx.exe
cmp analysis/samples/hello/hello_x64_signed.exe /tmp/exact.unpacked.exe

# 真实签名与验签（证书为实验自签）
OSC=tools/osslsigncode-root/usr/bin/osslsigncode   # 实验时免 root 解包的 osslsigncode（已随重型工具链清理）
$OSC sign -certs analysis/samples/certs/codesign.crt.pem \
    -key analysis/samples/certs/codesign.key.pem \
    -in analysis/work/pack-default/hello_x64.upx.exe -out /tmp/resigned.exe
$OSC verify -CAfile analysis/samples/certs/codesign.crt.pem -ignore-cdp -in /tmp/resigned.exe
```

> 本次实验用的 mingw-w64、osslsigncode、Wine 为免 root 下载 deb 后 `dpkg-deb -x` 到 `analysis/tools/`（实验后重型工具链已清理；`analysis/scripts/` 与 `analysis/samples|work/` 中的样本和产物保留）。Wine 运行用本地交叉构建的 `zlib1.dll`（源码取自 `vendor/zlib`）补齐其 user32 依赖。

### 6.2 实验产物索引

- 基线与签名样本：`analysis/samples/hello/`（`hello.c`、`hello_x64_stripped.exe`、`hello_x64_signed.exe`、`hello_x86_stripped.exe`、`hello_x86_signed.exe` 等）。
- 标志变体：`analysis/samples/flags/`（`cfg_x64.exe`、`cet_x64.exe`、`forceint_x64.exe`、`cfg_cet_x64.exe`）。
- 加壳/解包产物：`analysis/work/pack-default/`（含 `hello_x64.upx.resigned.exe`）、`pack-signed/`、`unpack-nonExact/`（含手工补目录项的 `..._restoredir.exe`）、`unpack-exact/`、`exact-pack/`、`pack-x86/`、`flags/`（cfg/cet/fi/aslrstrip 的 force/exact 产物与解包产物）。
- 两个分析脚本：`analysis/scripts/peinfo.py`、`analysis/scripts/make_flag_samples.py`。

### 6.3 与 UPX 自带测试的对应

本研究的关键观察与仓库自带测试规格一一对应，可作为结论的"官方意图"佐证：

- `misc/cmake/pe_exact_test.cmake:21-22`：exact 往返后 `compare_files input unpacked`（字节一致承诺）；
- `misc/cmake/pe_exact_test.cmake:50`：`cet` 变体在默认 exact 往返列表中（CET 不阻断）；
- `misc/cmake/pe_exact_test.cmake:83-91`：guard-cf 夹具 + `--force` exact 往返 + 不带 force 必须报 `GUARD_CF enabled PE files are not supported`；
- `misc/testsuite/pe_exact_fixture.cpp:126-181`：guard-cf 夹具使用与 UPX 相同的 `guard_offset = 14*pointer_size + 6*sizeof(DWORD) + 4*sizeof(WORD)` 计算 GuardFlags 偏移，并构造 `0x500/0x400` 标志；`:182-219` 构造类型 20、载荷 1 的 CET 调试项；
- `misc/cmake/self_pack_test.cmake:89`：UPX 对自身可执行文件做 `--exact` 自加壳测试。

---

## 7. 关键源码索引

| 主题 | 位置 |
|---|---|
| Security 目录无条件清零 | `src/pefile.cpp:2491-2493` |
| FORCE_INTEGRITY 拒绝/清除 | `src/pefile.cpp:2483-2488` |
| 异常入口 RVA 告警 / 疑似壳目录[15] | `src/pefile.cpp:2305-2309` |
| `--force` 总闸门 `needForceOption()` | `src/pefile.cpp:2480-2481`；`src/p_w64pe_amd64.cpp:155-165`；`src/p_w32pe_i386.cpp:148-160` |
| 重定位自动策略与 ASLR 冲突/清位 | `src/pefile.cpp:2319-2348` |
| GUARD_CF 拒绝 / GuardFlags 改写 `0x800` / 清位 | `src/pefile.cpp:2524-2542, 2552-2555` |
| CET 调试项保存与重新生成 | `src/pefile.cpp:2223-2236, 2774-2781, 2927-2939` |
| 输出头继承原头、CheckSum 清零、目录清零 | `src/pefile.cpp:2742-2755` |
| UPX0/UPX1 RWX 节标志 | `src/pefile.cpp:2865-2869` |
| exact 原始头/间隙保存 | `src/pefile.cpp:2608-2617, 2634-2653` |
| overlay 计算/检查/复制 | `src/pefile.cpp:2518-2522`；`src/packer.cpp:431-469` |
| 解包：恢复头、重建目录清零、overlay 回拷 | `src/pefile.cpp:3273, 3343-3353, 3401` |
| 解包篡改/版本告警 | `src/pefile.cpp:121-127, 3406-3459` |
| 选项默认值（overlay=copy、strip_relocs=-1、Manifest 不压缩） | `src/options.cpp:54, 84-85` |
| `--exact` 解析与互斥 | `src/main.cpp:187-188, 583-585` |
| `--strip-relocs` 解析 | `src/main.cpp:789-794`；帮助 `src/help.cpp:400-401` |
| i386 stub 重定位/PIC 选择与 dep hack | `src/p_w32pe_i386.cpp:103, 127-128, 168-196, 240-244` |
| amd64/arm64 PIC stub、ARM64 指令缓存刷新 | `src/p_w64pe_amd64.cpp:50, 130-131`；`src/p_w64pe_arm64.cpp:130-138` |
| PE 安全位常量定义 | `src/pefile.h:242, 312-322, 543` |
| exact/guard-cf/cet 测试规格 | `misc/cmake/pe_exact_test.cmake`；`misc/testsuite/pe_exact_fixture.cpp` |
| 用户文档（exact、force、strip-relocs、overlay） | `doc/upx.pod:176-177, 244-262, 855-946` |

---

## 8. 最终判断

- **默认 `upx file.exe`（不带 `--force`）对常见现代 PE 是"诚实"的**：NX/ASLR（含 HIGH_ENTROPY）/CET 声明与 Manifest/TLS 等结构被保留且有对应运行时支撑，CFG/FORCE_INTEGRITY 这类无法在壳模型中一致保留的强缓解会被直接拒绝，签名目录被移除这一事实虽无警告但可通过 PE 检查确知。体积收益（本研究样本体积下降约 41%~46%）与这些默认行为之间没有秘密的安全降级。
- **`--force` 是安全取舍的显式开关而非普通兼容性参数**：它让 UPX 清除 CFG/FORCE_INTEGRITY/ASLR 位并绕过若干结构检查；这些降级在加壳产物上是"声明与运行时一致"的（位和元数据同步改写），但会随普通解包固化，且使原有签名无论如何都不可能再验证。
- **脱壳恢复能力足以支持逆向/功能复原与 exact 字节往返，但不支持"脱壳即恢复签名信任"**：默认 `-d` 是重建式恢复（可运行、非字节一致、原签名失效）；`--exact` 是字节级恢复（原签名可再次验证），但需打包时选择且加壳发布物本身仍无签名。
- **面向交付的正确姿势**是把签名放在加壳之后、把缓解降级做成可审计的显式决策、把字节级复原能力（原始归档或 `--exact`）作为兼容兜底、并对目标 Windows 缓解策略与安全软件做实测和风险披露。体积收益与系统缓解之间不存在"两全且无成本"的默认配置：UPX 的 RWX 自解压模型与 CFG 元数据模型天然冲突，签名绑定与"改变文件字节"的加壳天然冲突——这些边界应由工具的拒绝/改写机制和发布者的流程共同守住。
