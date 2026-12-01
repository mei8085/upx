# UPX `--exact`（PE 精确还原）拒绝条件排查报告

调研对象：本仓库 UPX 5.3.2-git（commit `733a65d`），PE/PE32+/WinCE 路径
（`src/pefile.cpp`、`src/pefile.h`、`src/p_w32pe_i386.cpp`、`src/p_w64pe_amd64.cpp`、
`src/p_w64pe_arm64.cpp`、`src/p_wince_arm.cpp`、`src/main.cpp`、`src/packer_r.cpp`），
配套文档（`doc/upx.pod`）与测试材料（`misc/cmake/pe_exact_test.cmake`、
`misc/testsuite/pe_exact_fixture.cpp`），并以手工构造的最小 PE32 夹具在
`build/release/upx` 上做了实测复核。

---

## 1. 背景：精确还原到底要保住哪些字节

普通压缩模式下，UPX 在解压时是**重建**一个功能等价的 PE，而不是复刻原始字节。
`--exact`（`src/options.h:81`，注释原文 “user requires byte-identical
decompression”）则要求 `upx -d` 的产物与输入**逐字节相同**。为此压缩侧把普通模式会
丢弃或改写的原始信息原样塞进压缩负载，解压侧据此回放。具体保留机制：

| 保真信息 | 压缩侧保存位置 | 解压侧回放 | 普通模式的对应行为 |
| --- | --- | --- | --- |
| 原始 PE 头 + 全部节表 | `pack0` 直接从输入读回，写入 extra_info（`pefile.cpp:2608-2617`） | 原样作为 `oh`/`osection` 写出（`pefile.cpp:3273-3285, 3371-3372`） | 重建头、重算 `SizeOfHeaders`、清 `CheckSum`（`3350-3353`） |
| 节区原始数据之间的间隙（gap） | 按 raw 顺序逐段读取 gap，附在负载后（`pefile.cpp:2634-2647`），总长记入 `PeExactTrailer.gap_size` | 按 `rawdataptr` 回填 gap，且校验用量必须恰好相等（`pefile.cpp:3381-3399`） | 间隙被整体丢弃，文件变小 |
| DOS stub | `handleStub` 原样拷贝（`packer.cpp:416-429`；`pefile.cpp:2517,3234`） | 原样写出 | 同样保留，但 EFI 路径会换成 64 字节最小 stub（`pefile.cpp:2502-2515`） |
| 导入表（IAT/ILT/名称/描述符） | exact 下不做 memmove、不清零（`pefile.cpp:1208,1236,1242,1248`） | exact 下跳过 `rebuildImports`（`pefile.cpp:3315-3320`） | 重新布局并重建导入，字节变化 |
| 重定位表 | exact 下不 `fill(FILLVAL)` 覆盖原表（`pefile.cpp:560,625,672,737`） | `rebuildRelocs(...,exact=true)` 只回写映像内修正值、不重新生成表（`pefile.cpp:3060-3063`） | 重排/优化重定位，表内容变化 |
| 资源 / 导出 | exact 下不清空、不移动源数据（`pefile.cpp:1364,2134,2151,2168,2178`） | 跳过 `rebuildExports`/`rebuildResources`（`pefile.cpp:3324-3336`） | 压缩并重建资源目录 |
| TLS index 初值 | exact 下不清零（`pefile.cpp:1564`；`p_w32pe_i386.cpp:95` 等） | 保留磁盘上的初始化值，由 loader 处理 | 把 index 槽清零 |
| 调试目录 / CET 标志 | exact 下不填充调试目录，CET 项存入 `dbgCET_storage`（`pefile.cpp:2233-2242`） | 随原头恢复 | 清空调试目录 |
| 证书目录（Authenticode） | 仅清掉**压缩输出**头中的目录项，原始字节随负载/overlay 保留（`pefile.cpp:2492-2493`） | 目录项与签名 blob 逐字节恢复（实测 `signed` 夹具往返一致） | 同样清目录项，但重建后头布局已变 |
| Overlay | 仅允许 `copy`，逐字节拷贝（`packer.cpp:441-468`；`pefile.cpp:3401`） | 追加回放 | 可 `strip`/`skip` |
| 元数据版本与校验 | pack header 版本置为 `pe_exact_version = 14`（`pefile.h:47-48`；`pefile.cpp:2469`），尾部 8 字节 `PeExactTrailer{LE32 flags; LE32 gap_size}`（`pefile.cpp:66-72,2648-2652`） | 校验 `ph.u_len`、未知 flag、gap 用量，异常即 `throwCantUnpack`（`pefile.cpp:3254-3266,3390-3399`） | 版本为 `pe_version = 13`，无 trailer |

关键点：**精确还原始于“把每个字节都纳入可回放的账本”**。一旦某类字节当前没有对应的保存/回放通道，
或者保存它与另一项硬性约束冲突，代码就只能拒绝。这正是下面区分两类拒绝的依据。

---

## 2. 拒绝条件 ↔ 保真信息 对应表

下表“类别”一栏：

- **格式/语义冲突**：该限制是“逐字节还原”这一目标本身与 PE 语义或选项定义直接矛盾，
  放宽即违背 `--exact` 契约，无法靠补工程实现来满足。
- **当前实现限制**：原理上可以逐字节还原，但现有线性内存映像模型、loader/stub 或
  保存账本未覆盖该形态，需要新增机制才能支持；现状是主动 `throw` 而非产出错误字节。

### 2.1 选项层互斥（在 `main.cpp` 参数校验阶段即拒绝，根本进不到 PE 代码）

| # | 触发条件 | 位置 / 报错 | 与之冲突的保真信息 | 类别 |
| --- | --- | --- | --- | --- |
| 1 | `--exact` 与 `--strip-relocs` 同用 | `main.cpp:188` → `cannot use both '--exact' and '--strip-relocs'` | strip 会删除重定位节并改写 `Characteristics`/`SizeOfImage`（`pefile.cpp:559-572`），被删的节没有账本可回放 | **格式/语义冲突**（strip 的定义就是破坏性删除，与逐字节还原互斥） |
| 2 | `--exact` 与 `--overlay=strip` 同用 | `main.cpp:187` → `cannot use both '--exact' and '--overlay=strip'` | strip 会丢弃 overlay 字节，无法还原 | **格式/语义冲突** |
| 3 | 输入已带 `IMAGE_FILE_RELOCS_STRIPPED`、或 exact 下默认 strip 判定为真 | `pefile.cpp:2495-2498`：exact 强制 `strip_relocs=false`；已 stripped 则保留 stripped 状态 | exact 通过**内部关闭** strip 来保真，而非报错；说明 strip 与 exact 不可兼得 | 自动消解的**格式/语义冲突** |

### 2.2 PE 形态限制（进入 `pack0`/`readSections` 后的拒绝）

| # | 触发条件 | 位置 / 实测报错 | 还原它到底缺什么信息 | 类别 |
| --- | --- | --- | --- | --- |
| 4 | EFI 子系统（`EFI_APPLICATION/BOOT_SERVICE_DRIVER/RUNTIME_DRIVER/ROM`） | `pefile.cpp:2470-2471` `throwCantPackExact()`；实测 `option '--exact' does not work with this file` | EFI 路径会把 DOS stub 改写成 64 字节最小 stub（`2502-2515`）、关闭 stub 重定位走 PIC（`2505-2506`），且 EFI 不支持导入/TLS（`1030-1033,1485`）。现有 loader/stub 没有“原样回放 stub + EFI PIC 自举”的通道 | **当前实现限制**（非 PE 语义不可能，缺的是 EFI 专用 loader 与 stub 保真通道） |
| 5 | `IMAGE_SUBSYSTEM_WINDOWS_CE_GUI`（WinCE ARM） | `pefile.cpp:2470-2471`；实测同样 `throwCantPackExact`，测试 `upx-pe-exact-reject-wince` 锁定该文案 | WinCE 由独立类 `p_wince_arm.cpp` 处理，资源/重定位布局有平台约束（其 loader 要求重定位位于节首，见 `callProcessStubRelocs` 注释），未接入 exact 回放账本 | **当前实现限制**（平台代码未实现 exact） |
| 6 | 没有任何 raw-backed 节（所有节 `PointerToRawData==0`） | `readSections` `pefile.cpp:2374-2375` `exact PE requires a raw-backed section`（实测复现） | 解压写出以 raw 节为锚点回填 gap 与节数据（`3382-3397`）；无 raw 节则没有写出锚点，也没有可承载负载的原始节 | **当前实现限制**（纯 BSS/内存映像 PE 理论上可只靠元数据重建，但当前写出循环依赖至少一个 raw 节） |
| 7 | raw 节与头/彼此重叠，或 raw 范围越界文件尾 | `pefile.cpp:2381-2382` `overlapping or invalid raw sections`（实测复现） | 当前把节读入单一线性 `ibuf` 映像（`2429-2437`），重叠意味着同一文件偏移被两个节别名占用，线性模型无法表达“一份字节、两个虚拟位置”，回放时无法消歧 | **偏实现限制，但根因是数据模型**：病态 PE 常见于加壳/恶意样本；要支持需引入按偏移的别名表，且须先证明不是损坏文件 |
| 8 | 任意两节**虚拟范围**重叠（`vaddr` 区间相交） | `pefile.cpp:2385-2387` `overlapping virtual sections cannot be preserved exactly`（实测复现） | 解压缓冲按 RVA 线性寻址，虚拟重叠会在 `obuf` 中互相覆盖；exact 要求两个虚拟区间各自还原原始字节，线性映像存不下两份 | **当前实现限制**（同上，线性虚拟映像模型的限制） |
| 9 | 任一 raw 节的 `vaddr + SizeOfRawData` 越过末节按 SectionAlignment 对齐后的虚拟末端 `newvsize` | `pefile.cpp:2583-2587` `throwCantPackExact()`；测试 `upx-pe-exact-reject-raw-tail` 锁定文案 | 超出对齐虚拟末端的 raw 尾字节（raw size > 对齐后 virtual size 的部分）在普通模式会被截断（`2431-2432` 的 `jc=min(size,vsize)` 仅在非 exact 生效，exact 读全量），但 `ph.u_len`/`newvsize` 的账本按对齐虚拟末端划定，尾字节没有被纳入可写回的区间 | **当前实现限制**（尾字节本身可保存，缺的是把账本边界扩展到真实 raw 末端并在解压时写出） |

### 2.3 与 exact 无关、但同样会拦住的“坏文件”拒绝（所有模式都拒）

这些不是 exact 引入的限制，列出来是为了避免把它们误算成“精确还原的能力缺口”：

- 0 个节 → `No section was found`（`pefile.cpp:2299-2300`；测试 `reject-no-sections`，实测复现）。
- RVA 回绕/越界 → `readSectionHeaders` 的 wrap-around 检查（`2264-2282`）与读节时的
  `section size problem`（`2421-2422`；测试 `reject-wrapping-rva`，实测复现）。
- 文件对齐不是 2 的幂（`2311-2316`）、SectionAlignment 非 2 的幂（`2572-2576`）等。
- 机器类型不支持（IA64/LOONGARCH64/RISCV64/ARMNT/ARM64EC，`pefile.cpp:140-152`）、.NET（`2296-2297`）。

> 注意反向差异：普通模式特有的 `superfluous data between sections`（`2427-2428`）、
> 可写共享节（`2423-2426`）、raw>vsize 截断（`2431-2432`）在 **exact 下反而被绕过**，
> 因为 exact 必须保留这些“多余”字节。这进一步说明 exact 的目标是保真而非“规范化”。

---

## 3. 放宽限制的影响评估（安全 + 旧文件兼容）

### 3.1 不能用“程序还能跑”代替“逐字节还原”

实测对照（`gap` 夹具，节间含 0x200 填充、头字段为常规值）：

- 普通模式 `--force` 压缩再解压：**程序结构有效，但与原文件有 518 字节差异、文件由
  5120 缩到 4608**。差异分布：`0x96`、`0xd8` 两个头字段各 1 字节，以及
  `0xa00..0xc04` 共 516 字节——正是被丢弃的节间间隙与随之移动的偏移。
- exact 模式往返：`cmp` 完全一致（`EXACT-IDENTICAL`）。

结论：运行通过只证明**语义等价**，而 `--exact` 承诺的是**字节恒等**。任何放宽若让
某个此前被拒绝的形态“能压能跑”，都必须再用 `cmp`/哈希做端到端字节校验，否则不能宣称
支持精确还原。仓库自身的 CMake 测试也是这么做的：每个 exact 用例都带一个
`upx-pe-exact-compare-*` 的 `compare_files` 步骤（`pe_exact_test.cmake:22`），而拒绝
用例用 `PASS_REGULAR_EXPRESSION` 锁定报错文案（`78-125`）。

### 3.2 安全影响

1. **解析/解压攻击面扩大（第 7、8 项最敏感）**。重叠 raw/虚拟节是加壳器与恶意样本常用的
   反分析手法。当前线性 `ibuf/obuf` 模型天然拒绝别名；若为支持而引入偏移别名表，
   解压写出循环（`3382-3397`）和 gap 回填的边界校验都要重写，OOB 写/指针混淆的风险随之
   上升。放宽前必须先有区分“合法重叠 PE”与“损坏/恶意 PE”的校验，而不是单纯删掉 `throw`。
2. **安全缓解位只能在往返后恢复，压缩产物本身不带这些缓解**。`GUARD_CF`
   （`pefile.cpp:2525-2542`）与 `FORCE_INTEGRITY`（`2483-2488`）在压缩时被关闭，
   exact 下靠保存原头在解压后恢复（普通模式还会把 `GuardFlags` 改成 `0x800`，
   exact 则保留原值，见 `2531-2537`）。这意味着：
   - 放宽 EFI/WinCE（第 4、5 项）不能只跳过 `throwCantPackExact`，否则解压出的字节
     既不恒等、又可能丢失 CET/CFG 状态；需要配套 loader 与逐字节测试。
   - **Authenticode / 强制完整性签名在重打包后必然失效**（文件内容已变）。exact 能做到的
     只是把签名字节与目录项**逐字节还原**（实测 `signed` 夹具往返一致、目录项与 blob
     均恢复），但不会、也无法让“压缩后的那个文件”通过签名校验。报告与用户文档不得把
     “可还原签名字节”表述成“签名仍有效”。
3. **ASLR/重定位**。exact 强制不 strip 重定位（`2495-2496`），保留了 `DYNAMIC_BASE`
   所需信息，这是安全正向；若放宽 strip×exact 互斥（第 1 项），将产出无法再还原重定位、
   且可能被关掉 ASLR 的文件，属于明确的安全回退，不应放宽。

### 3.3 旧文件 / 旧版本兼容

1. **版本门控是刻意的安全/契约边界**。exact 把 pack header 升到 `pe_exact_version=14`
   （`pefile.h:48`），而 `canUnpackVersion` 只接受 12..14（`pefile.h:83-85`）。
   `testUnpackVersion` 对超出版本的文件报 “obsolete version and cannot be unpacked”
   （`pefile.cpp:121-126`）。因此**旧版 UPX 遇到 v14 exact 文件会拒绝，而不是悄悄解出一个
   非恒等文件**——这正是 `doc/upx.pod:863-865` 说明的行为。若放宽让旧解压器“尽力解压”，
   用户会在不知情下得到破坏 exact 契约的产物，比拒绝更糟，不建议改动。
2. **Trailer 前向兼容已有防护，扩展时须维持**。解压侧对未知 trailer flag 直接
   `throwCantUnpack("unknown exact flags")`（`3263-3264`），对 `gap_size` 越界、
   gap 用量不等都有硬校验（`3255-3256,3390-3399`）。放宽第 9 项（raw-tail）或新增保真
   类别时，应在现有 8 字节 trailer 上以**新 flag 位**扩展并保留这些校验，避免旧元数据被
   新代码误读。
3. **EFI/WinCE 放宽属于功能新增而非开关**。需要新增 PIC/EFI 与 CE 的自举 loader、
   stub 保真通道，并按 `pe_exact_test.cmake` 的模式补齐每子系统的
   pack→run→unpack→`compare_files` 全链路；在那之前保留 `throwCantPackExact` 是正确的
   失败方式（fail-closed），因为它阻止了“产出看似成功、实则字节错误”的更坏结果。

---

## 4. 实测复核记录（`build/release/upx`，最小手工 PE32 夹具）

| 夹具形态 | 命令 | 实际结果 | 对应表项 |
| --- | --- | --- | --- |
| 常规双节 PE | `--exact` 后 `-d` | 压缩成功，`cmp` 逐字节一致 | 基线 |
| EFI 应用子系统 | `--exact` | `CantPackException: option '--exact' does not work with this file` | §2.2-4 |
| WinCE GUI 子系统 | `--exact` | 同上 | §2.2-5 |
| 末节 raw 越过对齐虚拟末端 | `--exact` | 同上（`throwCantPackExact`）；普通 `--force` 可压缩 | §2.2-9 |
| 虚拟节范围重叠 | `--exact` | `overlapping virtual sections cannot be preserved exactly` | §2.2-8 |
| 无任何 raw 节 | `--exact` | `exact PE requires a raw-backed section` | §2.2-6 |
| raw 节重叠 | `--exact` | `overlapping or invalid raw sections` | §2.2-7 |
| 0 个节 | `--exact` | `No section was found` | §2.3 |
| 节间带 0x200 间隙 | 普通 `--force` 往返 | 可解压，但 518 字节差异、文件缩小 0x200 | §3.1 反例 |
| 同一带间隙文件 | `--exact` 往返 | 逐字节一致 | §3.1 正例 |
| 带证书目录的 PE | `--exact` 往返 | 目录项与签名 blob 逐字节恢复、整体一致 | §1/§3.2-2 |
| 任意 PE | `--exact --strip-relocs=1` | `cannot use both '--exact' and '--strip-relocs'` | §2.1-1 |
| 任意 PE | `--exact --overlay=strip` | `cannot use both '--exact' and '--overlay=strip'` | §2.1-2 |

---

## 5. 结论

1. **真正的格式/语义冲突只有“破坏性删除”类**：`--strip-relocs`、`--overlay=strip`
   （以及已 stripped 输入），因为被删除的字节在定义上不可回放。这类互斥应当保留。
2. **其余拒绝（EFI、WinCE、无 raw 节、raw/虚拟重叠、raw 尾越界）都是当前实现限制**，
   根因集中在两点：线性 `ibuf/obuf` 映像无法表达节区别名/重叠，以及 exact 保存账本
   （`newvsize` 边界、trailer、loader/stub）尚未覆盖这些形态。它们原理上可解，但需要
   新的数据模型或新 loader，不能靠删除 `throw` 放宽。
3. **放宽的首要代价是安全与契约，而不是“能不能跑”**：重叠节放宽会扩大不可信文件解析的
   内存破坏攻击面；CFG/CET/签名等缓解只能往返恢复、压缩产物不具备；v14 版本门控与
   trailer 校验保护旧版用户不致拿到静默失真的文件。
4. 验收任何放宽都必须以**端到端字节比对**（仓库已有的 `compare_files` 模式）为唯一通过
   标准，并配套拒绝文案测试与坏文件/恶意样本的边界用例；程序可运行只是必要条件，远不构成
   精确还原成立的证据。
