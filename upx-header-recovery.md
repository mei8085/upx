# UPX 头部改写场景下的识别、解释与还原链路分析

- 代码基线：`task/652`，`733a65d all: post-release version bump`
- 实测二进制：`build/release/upx`（`upx 5.3.2-git-733a65dfbb2f`，Linux x86-64，gcc 13.3）
- 方法：源码通读 + 对自建样本做黑盒对照实验（ELF/amd64、DOS/COM、人工构造 PE 探测面）。
  所有样本均为无危害的合成数据，放在仓库之外的临时目录，未使用容器。

---

## 0. 结论速览（直接回答两个问题）

**（1）不同“拒绝”结论能证明什么。**

| 结论（UPX 输出 / 退出码） | 证据等级 | 它能证明 | 它不能证明 |
|---|---|---|---|
| `NotPackedException: not packed by UPX`（**警告**，exit **2**） | L0 | 本次扫描的**定位锚点**没有命中（见 §2、§5.1） | 不能证明“没有 UPX 载荷”，更不能证明负载不可恢复 |
| `CantUnpackException: header corrupted 1/6/7/8/9` | L1 | 找到了 `UPX!` 锚点，但其后的**框架/长度**不成立 | 不能证明压缩流已损坏（负载常在） |
| `... file corrupted` / `IOException: bad seek` / `CantUnpack: header corrupted`（`packer.cpp:544`） | L1–L2 | `overlay_offset`、`c_len`、版本区间等**边界**不成立 | 不能定位“是头坏了还是数据坏了” |
| `unknown format %d` / `unknown compression method` / `cannot unpack UPX ;-)` / `need a newer version` / `I am not compatible with older versions` | L0–L2 | 仅证明**头部自述字段**被本版本策略拒绝 | 头部字段可由攻击者任意改写，因此对负载状态几乎零信息 |
| `Exception: checksum error` | L3 | 解压所得字节与**头部自述**的 adler 不一致（双侧可错） | 不能证明数据被改，也不能证明头字段被改；无法自证哪侧错 |
| `Exception: compressed data violation` | L3 | 块链未以 `b_info(sz_unc=0, sz_cpr="UPX!")` 正常收尾 | 不能证明前面的块不可解 |
| `CantUnpackException: file is possibly modified/hacked/protected`（仅 PE） | L2 | 命中 PE 布局启发式（`pefile.cpp:3414`） | 该启发式已被证明可规避（改 `e_entry` 即退化为 NotPacked） |
| `InternalError: unfilter-1` | L2 | 头里的 filter id 不在本构建过滤器表内（且为**致命**错误，中止批处理） | 不能说明载荷损坏 |
| **成功（exit 0）** | L4 | 在**该文件自身头部所声明的参数**下可解且自洽 | **不证明输入文件可信、也不证明输出等于原始程序**（§8） |

**（2）有充分依据的恢复 / 不可越过的边界。**

- 有充分依据（且不削弱检查）：①仅恢复被抹掉的 4 字节 `UPX!`（校验和本就不覆盖这 4 字节，属确定性还原）；②容忍尾部零填充（现状）；③在有界候选中重新定位 `PackHeader+overlay_offset`，但**只接受能通过全部原有校验的候选**，存在多解则拒绝并报告；④用独立几何证据（ELF `PT_LOAD`/`e_phoff` 推导、PE 节表）推导 `overlay_offset`，同样以全量校验为门槛；⑤把现有但**未被使用**的冗余证据（`l_info.l_checksum`、Mach 的聚合 adler、ELF shlib 已有的 `l_info/p_info` 交叉校验）接入校验，用于**区分损坏部件**；这属于加强而非放松。
- 不可做：改写任何语义字段后**重算头部校验和**来“修复”；把探测窗口里**首个** `UPX!` 当作真头（尾部 36 字节诱饵即可劫持解码与报错）；把 `NotPacked` 写成“无载荷”；把 `checksum error` 写成“负载损坏”；用版本降级（`version<10` 不校验头部校验和）来“修好” DOS 系格式；把 Mach 的成功解包当作与 ELF 同强度的验证。
- **“恢复成功”只能表述为**：在该打包文件自带的（可伪造）簿记参数下解码自洽。“可信”必须来自外部来源（已知良好原件哈希、签名、独立鉴定），UPX 输出本身不提供该结论。

---

## 1. 三条链路总览

```
识别：PackMaster::getUnpacker → visitAllPackers(try_can_unpack)
        └─ 各格式 canUnpack()/readPackHeader()/getPackHeader()/find_overlay_offset()
        结果三分：true=识别成功；false=本格式不对，继续下一个；-1=本格式已确认但未打包，立即终止
解释：PackHeader::decodePackHeaderFromBuf  (packhead.cpp:191)
        └─ 版本/格式决定头长 getPackHeaderSize (packhead.cpp:82)
        └─ version>=10 才校验 header_checksum（且校验和不含 magic，packhead.cpp:64）
还原：各格式 unpack() → Packer::decompress → ph_decompress (packhead.cpp:329)
        └─ c_adler（压缩流）→ 解压 → （可选）unfilter → u_adler（解压后）
        └─ 多块格式另有“逐块累加 + 末尾聚合 adler 比对”
```

关键点：识别、解释、还原三层的错误**不会被互相区分**，都折叠成两种异常类型（`NotPackedException` 是警告；其余为 `CantUnpackException`/`Exception`/`InternalError`）；且 `try_can_unpack` 只吞掉 `IOException`（`packmast.cpp:118-136`），任何 `CantUnpack` 都会**中止整个扫描**，后续格式不再有机会自证。因此报错文本可能来自一个与文件真实格式无关的 packer（实测见 §5.2 的格式诱饵）。

---

## 2. 链路一：识别

### 2.1 扫描与三分语义

`src/packmast.cpp`
- `VISIT` 宏按固定顺序实例化全部 packer（`:147`）；`canUnpack()` 的返回值：
  - `true` → 胜出，调用其 `unpack()`；
  - `false` → 继续下一个；
  - `-1`（`tribool::isThird()`）→ “本格式已确认，但肯定未打包”，`visitAllPackers` 立即返回 `nullptr`（`:159`），随后 `throwNotPacked()`（`:262-267`）。
- `NotPackedException` 被标记为警告（`except.h` 中 `super(m, true)`），`work.cpp:435-437` 据此映射为 `EXIT_WARN=2`；其它拒绝为 `EXIT_ERROR=1`。**exit 0 只代表“处理了文件”，不代表验证通过。**

### 2.2 各格式的“定位锚点”（决定 NotPacked 的真实含义）

| 格式 | 锚点与定位方式 | 失败时的返回值 | 源码 |
|---|---|---|---|
| ELF（`PackUnix` 通用探测） | 读文件尾最多 `2*4096+2*36+1` 字节；从最后一个**非零字节**回退 36 字节（`small=32+4`），在该窗口内 `find_le32` 找**首个** `UPX!`；头后紧跟 4 字节 `overlay_offset` | `false`→继续扫描 | `p_unix.cpp:569-600` |
| DOS/COM | 文件前 128 字节内找 `UPX!`，且 `file_size > c_len` | `false` | `p_com.cpp:202-207` |
| DOS/EXE | 头部之后 4096 字节内找头 | `false` | `p_exe.cpp:581-587` |
| PE | 仅当 `objs<=3` 且（`IDSIZE(15)!=0` 或 `e_entry > section[1].vaddr`）判为 `is_packed`；仅当 `section[0].name` 前 3 字节为 `"UPX"` 时，才在 `section[1].rawptr-64`（旧版在 `section[2].rawptr`）探测头 | `-1`/`false`/抛异常 | `pefile.cpp:3406-3457` |
| Mach | `canUnpack()` 先解析 `Mach_header`/load commands 得到风格与 `offLINK`，在 `__LINKEDIT`/EOF 附近探测；失败后还有多级“自救”搜头 | `false`/`true`/抛异常 | `p_mach.cpp:1647-1962` |
| vmlinux | 只在 `.text` 末尾 1024 字节探测；无头则返回 `-1`（“已知、未打包”） | `-1` | `p_vmlinx.cpp:625-640` |
| 其它（TMT/WCLE/DJGPP2/CPM86/TOS/PS1/Vmlinuz） | 各自结构探测后在固定偏移附近 `readPackHeader(n)` | `-1`/`false` | 见各文件 |

**由此可得 L0 结论的精确含义**：`NotPacked` 只等价于“上述*锚点*在某 packer 的*窗口*里没有以*预期框架*出现”。它不涉及数据段的可解性。

实测（ELF/amd64，`hello.upx`，头位于 `0x1980`，其后为 4 字节 `overlay_offset=472`）：

| 改动 | 结果 | 输出 vs 原件 |
|---|---|---|
| 基线 | exit 0 | 逐字节相同 |
| 尾部追加 N 个 `\x00`（N=1…5000） | exit 0 | 逐字节相同（零被当作填充剥掉） |
| 追加 1 个非零字节 `'J'` | exit 0 | 逐字节相同 |
| 追加 ≥2 个非零字节（2/3/4/16/100/4096） | **NotPacked（exit 2）** | 未产出；**头与压缩流均未受损** |
| 在头与 `overlay_offset` 之间插入 4 字节 | **NotPacked（exit 2）** | 同上 |
| 把 `UPX!` 4 字节改成 `XXXX` | **NotPacked（exit 2）** | 同上；把这 4 字节写回 `UPX!` 后 → exit 0，**逐字节相同** |
| 头被放在离文件尾 >8KiB 处（超出探测窗口） | NotPacked | 同上（窗口限制，见上表） |

即“锚点 + 尾部 4 字节必须正好收在最后一个非零字节处”。任何纯追加/插入的非零尾字节都会把窗口平移，导致 L0，而非数据损坏。PE 侧同理：把 `e_entry` 改到 `>= section[2].vaddr` 后，“modified/hacked”会被规避为 NotPacked（实测 `pe_renamed_entryhi` / `pe_hacked_entryhi2` 均 exit 2），说明该启发式不是肯定性识别。

### 2.3 尾部 36 字节诱饵可劫持解释

`find_overlay_offset` 取窗口内**首个** `UPX!`（`find_le32`，`packhead.cpp:192`），且不校验 `magic2`，也不要求头后那 4 字节与头之间存在其它结构。实测在合法文件尾部再追加 `32 字节头 + 4 字节字`（共 36 字节，正好让锚点落到诱饵上），解码即改用诱饵字段：

- 诱饵复制真实字段、`overlay_offset` 指向真实流 → exit 0，输出逐字节相同（说明“解释层可被整体替换”）；
- 诱饵把 version 改成 15 → `need a newer version of UPX`；
- 诱饵把 format 改成 12 → 报错甚至来自无关的 `PackLinuxI386sh`（`getVersion()=13` 而诱饵自称 14）；
- 诱饵把 format 改成 99 → `unknown format 99`；
- 诱饵调大 `c_len` → `header corrupted`。

**结论：报错文本可由攻击者在文件尾部 36 字节内任意导演，不能当作文件性质的正向证据。**

---

## 3. 链路二：头部解释（字段、长度、校验和与可信度地图）

### 3.1 布局与长度

`PackHeader::getPackHeaderSize`（`packhead.cpp:82-107`）：

| 版本 | DOS/COM/SYS | DOS/EXE | 其它 |
|---|---|---|---|
| `version <= 3` | 24 | 24 | 24 |
| `4..9` | 20 | 25 | 28 |
| `>=10` | 22 | 27 | 32 |

`>=10` 且非 DOS 的 32 字节布局（LE；`format>=128` 走 BE 分支）：

```
0  "UPX!"            4  version   5  format   6  method   7  level
8  u_adler           12 c_adler
16 u_len             20 c_len    24 u_file_size
28 filter            29 filter_cto 30 n_mru/filter_misc
31 header_checksum
```

COM 版：`16 u_len(le16)`、`18 c_len(le16)`、`20 filter`、`21 checksum`；EXE 版为 le24 长度 + `25 filter`/`26 checksum`。`version<=9` **没有** checksum 字段，且 filter 由 `level` 的 bit7 推导（`packhead.cpp:261-270`）。这些是 `header.S` 的镜像（`src/stub/src/include/header.S`）。

除 `PackHeader` 外，Unix 系尾部还有三个 12 字节结构（`p_unix.h:120-137`）：
`l_info{ l_checksum, l_magic, l_lsize(16), l_version, l_format }`、
`p_info{ p_progid, p_filesize, p_blocksize }`、
`b_info{ sz_unc, sz_cpr, b_method, b_ftid, b_cto8, b_extra }`（极旧版为前 8 字节）。

### 3.2 header_checksum 的数学性质（关键）

`get_packheader_checksum`（`packhead.cpp:64-74`）：跳过 magic 后，对 `4..size-2` 逐字节求和 `% 251`。因此：

1. **不覆盖 magic**：抹掉/改写 4 字节 `UPX!` 不会使校验失败（实测：`XXXX` 后校验字节仍与计算值一致）。这直接支撑“仅恢复 magic”的确定性恢复（§6 R1）。
2. **无密钥、无认证**：任何拥有格式知识的人都能对任意字段组合重算该字节。实测把 `c_len`、`adler`、`version`、`filter` 改后重算校验，可让 UPX 接受（例如 COM 头完全伪造，§8）。
3. **仅 `version>=10` 才比较**（`packhead.cpp:280-284`）。DOS 系允许 `version>=8/>=10`（`p_exe.h:53`、`Packer` 默认 `>=8`），故把 version 降到 `<10` 会**关掉这一层头部完整性检查**（实测 COM：`version=10` 且未重算 → `header corrupted 3`；改到 9 且不重算 → 头部校验被跳过，随后因 filter 语义改变被流 adler 拦住，报 `checksum error`）。这层被关掉并不自动意味着“可安全恢复”，只是少了一层防护。

### 3.3 字段可信度地图（“解释”的核心）

| 字段 | 是否被独立证据交叉校验 | 说明 |
|---|---|---|
| `magic` | 常量 | 唯一可确定性还原的字段 |
| `format` | **是（容器级）** | `getPackHeader` 要求 `testUnpackFormat(format)`（`packer.cpp:561`），而 packer 只有在其容器探测（ELF/PE/Mach 结构）成功后才被选中；因此 format 自述必须与容器一致才会被接受 |
| `version` | 否（仅区间） | 只有 `canUnpackVersion` 区间与 `ph.version > getVersion()` 两条范围检查（`packer.cpp:536,540`）；**原本设计的“两次头相互印证”是死代码**：`Packer::ph_version/ph_format` 恒为 `-1`（`packer.h:332-333`），全仓库无赋值，因此 `packer.cpp:137-149` 与 `pefile.cpp:120-126` 的 “program has been modified; run a virus checker!” 分支基本不可达 |
| `method` | 弱 | 只在 `{NRV2B,D,E,LZMA}` 内（`packer_c.cpp:54`）与解压能否成功 |
| `level` | 弱 | 只影响 `ph_skipVerify`（`packhead.cpp:315-323`，level<=1 且非 deflate/lzma 时跳过打包侧自检）与旧 filter 语义 |
| `filter`（头部级） | 弱/现代格式忽略 | 现代 ELF 用**逐块 `b_info.b_ftid`**，头部 `filter` 仅在 `szb_info==8` 的旧式路径生效（`p_unix.cpp:522-530`）；实测改 0x7f 仍逐字节正确 |
| `u_len`,`c_len` | 部分 | 多 extent 格式只用于分配/边界；ELF 主程序 `pack4` 明确把它们注释为“历史遗留的近似值”（`p_lx_elf.cpp` pack4 注释），实测改小/改大均逐字节相同；COM 单流格式则是硬约束（改 `u_len=0xffff` → `compressed data violation`；`u_len=0` → `header corrupted 4`；`c_len>=file_size` → `header corrupted`） |
| `u_adler`,`c_adler` | **流本身**（双侧可错） | 只与“实际解码/压缩字节”比较，不能判别是数据错还是字段错 |
| `u_file_size` | **是（几何）** | ELF 的 `find_LOAD_gap` 用它与 `PT_LOAD` 求交（`p_lx_elf.cpp:5896`）；改小到 100 实测报 `bad input: PT_LOAD beyond end-of-file`；shlib 路径还要求 `p_info.p_filesize == ph.u_file_size`（`p_lx_elf.cpp:7158,7362`） |
| `overlay_offset`（头后 4 字节） | 半独立 | 必须落在文件内且其后结构成立；`p_unix.cpp:597-599` 只检查 `>= file_size`；ELF 主程序的正确值可由 `sz_elf_hdrs + sizeof(l_info)` 由 ELF 头/Phdr 数**确定性推导**（`p_lx_elf.cpp:6710,6788`） |
| `l_info.l_magic` | 是 | 主程序路径**只**校验它（`p_lx_elf.cpp:7873,9161`）；实测破坏 → `l_info corrupted`；还原 `UPX!` → 逐字节相同；`l_checksum/l_lsize/l_version/l_format` 在该布局下改 0/0xffff/+8 均无影响 |
| `l_info`（shlib 路径） | **是** | `l_lsize==lsize`、`p_filesize==ph.u_file_size`、首块覆盖 Elf 头才放行（`p_lx_elf.cpp:7156-7161,7361`） |
| `l_info.l_checksum` | **未使用** | 打包时对 loader 算 adler 写入（`p_unix.cpp:258-259`、`p_mach.cpp:558`），解包从不比对；实测清零无影响。属“休眠冗余证据”，可用于区分 loader 损伤，但 adler 无密钥、可重算，不能当认证 |
| `p_info` | 是（Unix） | 用于 `orig_file_size`/`blocksize` 边界与总输出长度核对（`p_unix.cpp:624-643,715-720`） |

---

## 4. 链路三：还原与“成功”到底验证了什么

| 格式族 | 压缩流 (`c_adler`) | 解压后 (`u_adler`) | filter 后再验 | 聚合/总长核对 | 结论强度 |
|---|---|---|---|---|---|
| ELF（`p_lx_elf` + `p_unix::unpackExtent`） | 逐块累加，末尾**聚合比对**（`8180/9445`） | 同上，且**先 unfilter 再计入** | **是**（逐块 `b_ftid`） | 是（`orig_file_size`/`total_out`） | 强（仍只是自洽） |
| 通用 Unix / shlib | 同 ELF | 同 ELF | 是 | `total_out != orig_file_size` → EOF 异常 | 强（自洽） |
| PE | 单流 `decompress(...,true)` | 是（解压后、**filter 前**） | **否**：`ft==nullptr` 时只校验过滤前字节，随后 `ft.unfilter` 另行执行（`pefile.cpp:3250,3299-3306`） | 无 | 中：过滤阶段不受校验约束 |
| DOS/COM、TMT、TOS、WCLE、DJGPP2、CPM86、PS1 | 单流 | 是（过滤前） | **否**（同 PE 模式：`p_com.cpp:228-233` 先 `decompress` 再 `ft.init(ph.filter)`） | 无 | 中：**错误但合法的 filter id 会静默产出错误字节**（实测 COM：id 38/70/73 → exit 0，输出≠原件；id 0x7f → `InternalError: unfilter-1`） |
| Mach | 逐块累加 | 逐块累加 | 逐块 | **无任何聚合比对**（`p_mach.cpp` 中 `c_adler/u_adler` 仅累加，无 `!=` 比较） | 弱于同源 Unix |
| vmlinux | 依 `p_note0` 结构解析 | 首块 `verify=false`，随后结构校验 | 否 | `has_valid_vmlinux_head` | 中 |

要点：
- `ph_decompress`（`packhead.cpp:329-357`）的校验顺序是：先对 `c_len` 字节算 `c_adler` → 解压 → 可选 `ft->unfilter` → 对输出算 `u_adler`。`ft` 为 `nullptr` 时，`u_adler` 只覆盖**过滤前**数据。
- filter 自带的 adler 复核（`filter.cpp:164-166`）只在 `verify_checksum==true && clevel!=1` 时执行，而解包侧调用 `unfilter` 从不传 `true`。所以“解包成功”对 DOS/PE 家族**不保证过滤结果正确**。
- “`checksum error`”是**双侧模糊**：`(数据错, 头字段对)` 与 `(数据对, 头字段错)` 产生同一现象；只有外部参照或冗余证据才能定侧。

---

## 5. 拒绝结论的证据等级与可恢复性

### 5.1 分级

- **L0 无锚点**：`NotPacked`（exit 2）。仅“锚点未命中”。负载可能完好（§2.2 实测）。
- **L1 锚点命中、框架断裂**：`header corrupted 1/6/7/8/9`、`file corrupted`（offset/边界）、`IOException: bad seek`。证明“此处确有 UPX 记号，但不能据此得到合法头/流地址”。可恢复性取决于断裂处能否由冗余证据重推（R1–R4）。
- **L2 头字段内部不一致**：`header corrupted 3/4`、`unknown format`、版本/方法策略拒绝、PE 启发式。证明**自述字段**不满足本版本约束；因字段可伪造/可导演（§2.3），对数据几乎无信息。
- **L3 流层不一致**：`compressed data violation`（缺 EOF 记号）、`checksum error`（adler 不匹配）、`unfilter-1`（filter 不在库中）。证明具体环节不自洽，但仍是双侧/局部信息。
- **L4 成功解码**：仅为“自洽”（§8）。

### 5.2 实测拒绝矩阵（节选，`$LAB` 为一次性样本目录）

| 样本 | 改动 | exit | 消息 | 输出 |
|---|---|---|---|---|
| `hello.upx` | 无 | 0 | — | 与原件逐字节相同 |
| `t1` | version→0xff | 1 | `cannot unpack UPX ;-)` | 无 |
| `vv12/vv13/vv14` | version→12/13/14（重算校验） | 0 | — | 逐字节相同（ELF 接受 11..14） |
| `vv15/vv16` | version→15/16 | 1 | `need a newer version of UPX` | 无 |
| `v9/v10` | version→9/10（ELF） | 1 | `I am not compatible with older versions of UPX` | 无 |
| `t3` | 抹掉 4 字节 `UPX!` | 2 | `not packed by UPX` | 无 |
| `t3_restored` | 写回 `UPX!` | 0 | — | **逐字节相同** |
| `j2…j4096` | 尾随 ≥2 非零字节 | 2 | `not packed by UPX` | 无（数据未损） |
| `t20/t21` | 截掉尾部 36 字节（保留/不保留 4 字节 offset） | 1 | `header corrupted 1` | 无 |
| `gap4` | 头与 offset 间插 4 字节 | 2 | `not packed by UPX` | 无 |
| `t4` / `zeros` | 校验字节翻转 / 头部字段清零 | 1 | `header corrupted 3` / `unknown format 0` | 无 |
| `t22` | 尾部追加伪造头（校验错） | 1 | `header corrupted 3` | 无 |
| `dec_v15/dec_fmt12/dec_fmt99` | 尾部 36 字节诱饵改字段 | 1 | `need a newer version` / 同 / `unknown format 99` | 无（报错由诱饵导演） |
| `ck_cadler` / `ck_uadler` | adler 改 + 重算校验 | 1 | `checksum error` | 无 |
| `b_end` | EOF 标记 `UPX!` 改坏 | 1 | `compressed data violation` | 无 |
| `u4` / `decoy_bad_oo` / `decoy_oo_ffff` | `overlay_offset`→0 / 0xffff | 1 | `IOException: bad seek 2` / `file corrupted` | 无 |
| `u1` | `l_info.l_magic` 改坏 | 1 | `l_info corrupted` | 无 |
| `l_restore` | 还原 `l_info.l_magic` | 0 | — | 逐字节相同 |
| `lsize0/lsizeffff/lver0/lfmt0` | 主程序 ELF 的 `l_info` 其余字段 | 0 | — | 逐字节相同（该路径不依赖它们） |
| `t19` | `u_file_size`→100 | 1 | `bad input: PT_LOAD beyond end-of-file` | 无 |
| PE `pe_hacked` | `UPX0/1/2` 布局、entry 落在段内、无合法头 | 1 | `file is possibly modified/hacked/protected` | 无 |
| PE `pe_hacked_entryhi2` / `pe_renamed_entryhi` | 同上但 `e_entry ≥ section[2].vaddr` | **2** | `not packed by UPX` | 无（启发式被规避） |
| PE `pe_phfound` | 提供合法 `PackHeader` | 1 | `checksum error`（已进入解压） | 无 |
| COM `c_v10` | v13→10，重算校验 | 0 | — | 逐字节相同（允许的版本降级） |
| COM `cv10_lv8` | v13→10，不重算 | 1 | `header corrupted 3` | 无 |
| COM `cv9_lv8` | v13→9（头部校验被跳过） | 1 | `checksum error`（filter 语义变） | 无 |
| COM `cff38/cff70/cff73` | filter 改成其它**合法** id | **0** | — | **≠原件**（过滤阶段无校验） |
| COM `cf127` | filter=0x7f | 1 | `InternalError: unfilter-1`（致命，中止批处理） | 无 |
| COM `forged2` | 完全伪造的头（见 §8） | **0**（`-t` 亦 0） | — | **= 攻击者指定负载** |

---

## 6. 有充分依据的恢复（不削弱检查）

先给出判据 **P**：一次恢复是正当的，当且仅当 (a) 写入的值由**受损字段之外**的证据决定；(b) 过程确定/有界，不出现“攻击者可选中的多解”；(c) 恢复后**全部**原有校验仍然强制执行；(d) 恢复作为显式事件被报告（输出/退出码/日志）。

### R1. 仅还原 4 字节 `UPX!`（依据最强）

- **依据**：校验和不覆盖 magic（§3.2），头其余 31 字节未被改动；丢弃的只是一个常量。
- **条件**：其余字节与本字段集原样保留；不触碰任何语义字段。
- **验证**：实测抹除后 `NotPacked`，写回后 exit 0 且**逐字节相同**；下游解压/adler 校验全部照常通过。
- **仍然不能证明**：文件来源与真实性；“此文件原本就是 UPX 产物”仍只是推断（但 31/32 字节自洽 + 容器结构已足以支持“头字段完好、仅标记被抹”的**局部**结论）。

### R2. 容忍尾部零填充（现状即可，保留）

- **依据**：零字节不是打包结构的一部分（`find_overlay_offset` 已剥零，`p_unix.cpp:588`）。
- **不削弱**：解压端仍按头 + `overlay_offset` 严格取流，并做全部校验；实测追加 5000 个零仍逐字节相同。

### R3. 有界“重锚定”而不是“第一个解析成功的头”

- **问题**：现实现要求“头 + 4 字节 offset 恰好收在最后一个非零字节”，任何 ≥2 字节非零尾/插入都会退化为 L0；同时“窗口内首个 `UPX!`”可被 36 字节诱饵劫持。
- **正当做法**：在窗口内枚举候选 `(header_start, header_size, overlay_offset)`，其中 `header_size` 只能取 `getPackHeaderSize` 的有限枚举，并且：
  1. 头的 `format` 必须与**容器探测结果**一致（独立证据，`testUnpackFormat`）；
  2. `overlay_offset` 必须指向文件内、且其后 `p_info/b_info` 或 `l_info` 能成立；
  3. 解码必须通过**全部**原有校验：块尺寸、EOF 记号、`c_adler`、`u_adler`（以及若启用的 `l_checksum`）；
  4. 若多个候选同时通过 → **拒绝并报告多解**（不得择一）。
- **为什么这不是放松**：没有删除任何检查；接受条件严格强于现状（现状只做“能解析”）；只是把“不能解析”细化为“有一个能全量校验的候选”。
- **仍然不能证明**：多层级校验都建立在可伪造字段上，因此 R3 提高的是**可恢复性/可用性**，不是真实性。

### R4. 用几何证据推导 `overlay_offset`（确定性，而非猜测）

- **依据**：ELF 主程序的 `overlay_offset` 在打包时由 `sz_elf_hdrs + sizeof(l_info)` 确定（`p_lx_elf.cpp:6710,6788`；`sz_elf_hdrs = e_ehsize + e_phnum*sizeof(Phdr)` 由 `e_phoff` 相邻性约束，`p_lx_elf.cpp:1114-1128/296-302`）；PE 可由节表原始指针推导探测位置（`pefile.cpp:3415-3422`）。
- **条件**：仅在尾部 4 字节缺失/损坏时作为**候选生成器**；仍须通过 R3 的全部校验与“多解即拒”。
- **注意**：shlib 场景的 `xct_off` 涉及 `--android-shlib`/`asl` 变体，几何推导不唯一，应在候选集合中穷举变体并全部验证，不允许“取第一个能解的”。

### R5. 接入“已存在但休眠”的冗余证据（加强，而非恢复）

- `l_info.l_checksum`：打包时写入、解包从不使用（`p_unix.cpp:258-259`）。启用它可在 `l_lsize` 与 loader 定位成功后校验 loader 完整性，从而把“checksum error”细化为“loader 坏 / 数据坏 / 头字段坏”。若同时把 `l_lsize` 纳入 shlib 已有的交叉校验风格（主程序路径目前只校验 `l_magic`，`p_lx_elf.cpp:7873`），可让主程序路径也具备“头字段 + 结构”双重约束。
- Mach 聚合 adler：`p_mach.cpp` 只累加不比对；接入后 Mach 的成功结论可达到 Unix 同源路径的强度。
- **边界**：这两项均是无密钥 adler，只能证明“自洽/未意外损坏”，仍**不能**证明来源可信；报告中必须如此表述。

### 明确属于“恢复”，但结论表述必须降级的情形

- 主程序 ELF 的 `l_lsize/l_version/l_format` 被改写：实测不影响输出（该布局不依赖它们）。正确结论是“**元数据字段损坏，不影响负载**”，而不是“文件损坏”；但也不能写成“头部完好”。
- `u_len/c_len` 在多 extent 格式中被改写（实测逐字节相同）：结论应为“头字段与流无绑定，属无效元数据”，不得据此下“数据/头哪侧错”的判断。
- 仅凭 `unknown compression method` / `need a newer version`：正确结论是“**本构建能力不足**”，可恢复性未知，绝不可写“不可恢复”。

---

## 7. 不充分或禁止的“恢复”

| 编号 | 做法 | 为何不行 |
|---|---|---|
| N1 | 改任何语义字段后**重算** header_checksum 并称为“修复” | 校验和是无密钥 sum%251（`packhead.cpp:64-74`），重算等于把篡改洗成“合法”。会把“被改写的头”与“原始头”混为一谈 |
| N2 | 取探测窗口**首个** `UPX!` | 已被 36 字节尾部诱饵劫持（§2.3）；报错文本可被导演 |
| N3 | 把 `NotPacked` 写成“无 UPX 载荷/负载不可恢复” | 抹 magic、≥2 字节尾、头超出 8KiB 窗口都会产生 NotPacked，而负载完好 |
| N4 | 把 `checksum error` 写成“数据被破坏” | 双侧模糊（§4）；仅改 `c_adler`/`u_adler` 字段即可产生（实测 `ck_cadler/ck_uadler`） |
| N5 | 把 version 降到 `<10` 以绕过头部校验和 | DOS 系允许，但这是**去掉一层检查**；且 filter 语义改变会被流 adler 拦住（实测 `cv9_lv8`）。若同时改写 adler 以“过校验”，则输出已不再是被打包的程序 |
| N6 | 用 header 的 `version/level/filter` 去**定义**还原语义后宣称成功 | 这些字段只被范围/静态表约束；COM 实测把 filter 改成其他合法 id → exit 0、`-t` 通过，输出却与原件不同 |
| N7 | 把 Mach 的成功解包当作与 ELF 同等强度的验证 | Mach 缺少端到端 adler 比对（§4） |
| N8 | 在失败时留下半成品输出作为“可继续分析的材料” | `do_files` 失败即 `unlink_ofile`（`work.cpp:433-437`），实测失败样本无 `.out` 残留；反之成功会**就地覆盖输入**（§8） |

---

## 8. “恢复成功 ≠ 输入可信”的实证与信任边界

### 8.1 完全伪造的 COM 头

构造（全部为无害数据）：取两份各自经 UPX 正常打包的 `.com`（A、B），生成

```
forged.com = "FAKE-HOST-STUB-" + A 的头模板(22 字节，含 "UPX!"/version=13/format=1)
             （其中 method/level/u_adler/c_adler/u_len/c_len/filter 全部替换为 B 的值，
              并按 sum%251 重算校验字节）
           + B 的压缩块
           + 'JUNK' 填充到 ≥1024 字节（绕过 work.cpp:241 的最小文件限制）
```

结果：
- `upx -d forged.com` → **exit 0**，输出**逐字节等于 B 的原始程序**；
- `upx -t` → exit 0；
- `upx --fileinfo` → `i086-dos16.com, dos/com / compressed by UPX 13, method 4, level 8, filter 0x06`。

文件里没有真实 stub、前缀任意、头与流来自两份不同产物，UPX 仍报告“成功”。因此：

> **exit 0 + 全部校验通过，只证明：在该文件自述的参数下，解码字节与该文件自述的 adler 相等。** 两个“自述”都由攻击者书写，校验和可自行计算；header 校验和、adler、`-t`/`-l`/`--fileinfo` 均不提供来源认证。

### 8.2 取证/报告时的硬约束

1. **就地覆盖**：默认 `-d` 成功后执行 `unlink(iname); rename(oname, iname)`（`work.cpp:363-386`），实测 `hello.upx` 被解包结果替换。对被怀疑改写的样本，必须先留证（`-o` 或 `--backup`），否则唯一证据被销毁。
2. **失败无残留**：失败路径删除临时输出（`unlink_ofile`），不要假设“失败=有半成品可看”。
3. **警告语义**：`NotPacked` 是 warning（exit 2）。默认 `verbose=2`；`-q` 只降到 1，仍打印；`-qq` 才静默。批处理脚本必须把 exit 2 与 exit 1 分开处理。
4. **`--fileinfo` 是“头自述的复述”**：`getPackHeader` 在 `CMD_FILEINFO` 下跳过 `testUnpackVersion`（`packer.cpp:540`），且输出直接打印 version/method/filter，天然继承头字段的可伪造性。
5. **推荐的状态词**（不要用一个“成功/失败”了结）：
   - `VERIFIED_DECODE`：全量校验通过且未做任何恢复；
   - `RECOVERED_MAGIC_ONLY`：仅 R1，注明下游仍全量校验；
   - `RECOVERED_REANCHORED(candidates=n)`：R3/R4，注明候选与多解；
   - `HEADER_METADATA_DAMAGED(fields=…)`：如主程序 ELF 的 `l_info` 其余字段、多 extent 的 `u_len/c_len`；
   - `STREAM_INCONSISTENT(checksum|eof|filter)`：L3，注明双侧模糊；
   - `NO_ANCHOR`：L0，附“负载状态未知”；
   - `UNSUPPORTED(version|method|filter)`：能力拒绝，附“可恢复性未知”。
   任何产出统一标注 **trust = unattested**，除非存在外部来源证据。

---

## 9. 建议的最小改动（均不削弱现有检查）

1. **区分 L0–L4 的报告**：让 `NotPackedException` 携带“已探测的锚点/窗口”信息；`CantUnpackException` 携带失败阶段（锚点/框架/字段/流）。这不改动判定逻辑，只改可观测性。
2. **探测阶段的多候选检测**：若窗口内出现 >1 个可解析候选，显式报告“多头部候选”，避免 36 字节诱饵静默替换解释。
3. **R1 显式化**：当 `magic` 缺失但其后字段的校验和自洽、且容器/结构一致时，输出专用状态 `HEADER_FIELDS_INTACT_MAGIC_ERASED`，而不是 `NotPacked`。
4. **R3/R4 的接受门槛**：只在全量校验通过时接受重锚定；多解即拒。禁止任何“为通过校验而重算被改字段”的行为。
5. **启用休眠证据**：解包时校验 `l_info.l_checksum`（并按 shlib 既有风格为主程序路径补 `l_lsize` 交叉校验）；为 Mach 增加聚合 adler 比对；把 COM/PE 家族的 `unfilter` 改为“先过滤后校验”或传 `verify_checksum=true`，消除“错误 filter id 静默出错”。
6. **取证保护**：对 `CMD_DECOMPRESS` 且检测到异常头字段的输入，默认要求 `--backup` 或拒绝就地覆盖。

---

## 10. 未实测项（如实标注）

- Mach-O 的打包样本未能生成（`--force-macos` 下样本 `NotCompressible`），Mach 相关结论均来自源码（`p_mach.cpp:1647-1962`、`1500-1650`）。
- PE 的合法打包样本未能生成（无 mingw/wine），PE 结论来自人工构造探测面（`pe_hacked*`、`pe_phfound`）与源码（`pefile.cpp:3406-3457`、`3250,3299-3306`）。
- TOS/WCLE/DJGPP2/CPM86/PS1/Vmlinuz 仅源码分析；其共用 `PackUnix::unpack`/单流 `decompress` 的校验模式与 COM 一致（见 §4）。
- 所有行号以本仓库 `733a65d` 为准；临时样本在仓库外一次性目录中，可按 §2.2/§5.2/§8.1 的步骤复现，不入库。

---

## 附录 A：一句话判据

- **`NotPacked`（exit 2）**：锚点未命中 ⇒ 负载状态**未知**，不是“没有载荷”。
- **`header corrupted 1/6/7/8/9`、`file corrupted`（offset）**：锚点命中、框架断裂 ⇒ 头/流的位置信息丢失；若能用**几何或常量**确定性补回且全量校验通过（R1/R3/R4），恢复有依据。
- **`header corrupted 3/4`、`unknown format/method`、版本拒绝、PE hacked**：**自述字段**不满足约束 ⇒ 字段可伪造、报错可导演；对数据几乎无信息，除非另有独立证据。
- **`checksum error`、`compressed data violation`、`unfilter-1`**：流层不自洽 ⇒ 双侧/局部；不得据此断言“数据损坏”或“头损坏”。
- **exit 0**：自洽 ⇒ **不是**可信输入的证据。恢复结论必须写明“依据哪些独立证据、恢复了哪些字段、哪些检查仍然通过”，并统一标注 `trust=unattested`。
</content>
</invoke>
