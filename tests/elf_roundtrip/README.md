# UPX ELF 装载布局往返契约集成测试

本目录是为 UPX 编写的 **ELF 可执行文件加壳往返契约（round-trip contract）**
集成测试套件，覆盖不同装载布局（load layout）下的两条承诺：

1. **被接受的文件**：加壳后保持原程序的可观察行为；`upx -t` 完整性检查、
   加壳程序运行、`upx -d` 脱壳结果三者相互一致（脱壳产物与原文件逐字节相同，
   脱壳/加壳程序的退出码、stdout、stderr、文件副作用完全一致）。
2. **无法保持装载约束的文件**：UPX 必须给出**清楚的拒绝**（非零退出码 +
   指名违规约束的诊断 + 不留下输出产物 + 不修改输入材料）。
   套件从不把“压缩阶段返回成功”单独当作“支持”——正向夹具只有在
   pack → `-t` → 运行加壳体 → `-d` → 运行脱壳体 → 再次加壳 整条链
   全部通过时才计为通过。

所有输入材料均由本目录 `fixtures/src/` 下的源码用本机工具链**本地生成**，
不需要网络或预编译二进制。

## 运行

```bash
# 直接运行（自动使用仓库内已构建的 ../../build/release/upx）
bash tests/elf_roundtrip/run_integration.sh

# 指定 UPX 与工作目录
bash tests/elf_roundtrip/run_integration.sh \
    --upx /path/to/upx \
    --work-dir /tmp/elf-rt-work \
    --fixtures-dir /tmp/elf-rt-fixtures

# 强制重新构建全部夹具
bash tests/elf_roundtrip/run_integration.sh --rebuild-fixtures

# 增加 LZMA 方法矩阵（默认只跑 default 与 nrv2e）
RT_METHODS="default nrv2e lzma" bash tests/elf_roundtrip/run_integration.sh

# 只跑名称含某子串的正向夹具（阴性/篡改组在带 --filter 时跳过）
bash tests/elf_roundtrip/run_integration.sh --filter custom-split
```

也已接入 CTest（在仓库根执行过 CMake 配置后）：

```bash
cmake -S . -B build/release          # 若 CMakeLists 有更新需重新配置
ctest --test-dir build/release -R '^upx-elf-roundtrip$' --output-on-failure
```

退出码：`0` 全部检查通过；`1` 有检查失败；`2` 环境/用法错误（找不到 UPX、
工具链缺失、夹具构建失败）。

依赖：`bash`、`gcc`/`cc`（x86-64）、GNU `as`/`ld`（需支持 `as --32` 与
`ld -m elf_i386`，用于 ELF32 夹具；Linux 内核需带 ia32 兼容以运行该夹具）、
`python3`（用 `-I` 隔离模式运行生成器与篡改辅助）、`readelf`/`cmp`/`sha256sum`。

## 目录结构

```
tests/elf_roundtrip/
├── run_integration.sh              # 主测试 harness（断言、计数、分组）
├── README.md
├── .gitignore                       # 忽略 work/ 生成产物
├── lib/
│   └── tamper_packed.py             # 确定性篡改 PackHeader 校验区的辅助脚本
└── fixtures/
    ├── make_fixtures.sh             # 构建全部正向/边界夹具 + 生成阴性材料 + 自检
    └── src/
        ├── behavior.c               # 确定性可观察行为程序（TAG/SUM/参数/标准输入/副作用/退出码）
        ├── i386_behavior.s          # ELF32 i386 裸系统调用汇编夹具（int $0x80）
        ├── custom_layout.ld         # 自定义多 LOAD 布局链接脚本（0x400000/0x402000/0x410000/0x420000）
        └── gen_reject_fixtures.py  # 手工构造违反装载约束的最小 ELF 阴性材料
```

运行后生成（均在 `work/` 或 `--work-dir` 下，不入库）：

- `work/fixtures/`：构建出的 ELF 夹具、`fixtures.tsv` 清单、
  `reject/MANIFEST.reject`（阴性材料与期望正则）。
- `work/run/cases/<name>/`：每个夹具的 orig/packed/unpacked 产物、
  各步骤 UPX 日志、行为捕获文件、拒绝/篡改用例目录。

## 正向布局矩阵（Group 1）

每个可执行夹具都以**同名目录 + `./<name>`** 方式运行，使 `argv[0]` 在
原始/加壳/脱壳三阶段完全一致；行为比较覆盖两个场景：

- 场景 A：`probe alpha EXIT:0`，固定 stdin 行、固定 `UPX_RT_ENV`、
  通过 `UPX_RT_OUTFILE` 写确定性 sidecar；比较 rc/stdout/stderr/sidecar。
- 场景 B：`exitcheck EXIT:7`，验证进程退出码透传（C 夹具基线必须为 7；
  汇编夹具忽略参数，基线为 0，三阶段仍须一致）。

| 夹具 | ELF 类型 | 链接/装载特征 | 覆盖的布局约束 |
|---|---|---|---|
| `exec-dynamic` | ELF64 ET_EXEC | gcc `-no-pie`，动态链接 glibc，4 个分离 LOAD（R 头/R-X/R/RW） | 经典固定基址 + PT_INTERP 布局 |
| `pie-dynamic` | ELF64 ET_DYN | 发行版默认 PIE，动态链接，含 `__libc_start_main` PIE 启发式 | 位置无关可执行布局 |
| `exec-static` | ELF64 ET_EXEC | `-static -no-pie`，无 PT_INTERP，静态 glibc 大段映射 | 静态链接、无解释器布局 |
| `pie-static` | ELF64 ET_DYN | `-static-pie`，静态 PIE | 静态位置无关布局 |
| `custom-split` | ELF64 ET_EXEC | 自定义链接脚本：R 元数据@0x400000、R-X@0x402000、R@0x410000、RW@0x420000，段间大间隙、权限分离 | 非默认 VMA/对齐、多 LOAD 间隙、首 LOAD 覆盖 offset 0 头 |
| `clang-exec-dynamic` | ELF64 ET_EXEC | clang 18 + bfd ld `-no-pie` | 不同编译器代码生成/节布局 |
| `i386-asm` | ELF32 ET_EXEC | `as --32` + `ld -m elf_i386`，裸 `int $0x80` 系统调用，无 32 位 libc | ELF32/i386 装载类、4 个 LOAD（含 filesz=0 的 BSS 段） |

每个布局在 `default` 与 `nrv2e`（可选 `lzma`）两种压缩方法下执行完整链：
pack → `upx -l` 格式识别 → `upx -t [OK]` → 运行加壳体比对 →
`upx -d` → **`cmp` 脱壳产物与原文件逐字节相同** → 运行脱壳体比对 →
脱壳产物再次 pack 并 `-t`（恢复回路）。

另有 Group 2 对 `libbehavior.so`（ET_DYN 共享对象）做**仅可逆性**检查
（pack/`-t`/脱壳逐字节一致；`.so` 无有效入口，不做直接运行承诺）；
若某 UPX 构建明确拒绝该共享库，套件要求拒绝诊断清楚，两种结局都算契约成立。

## 阴性拒绝矩阵（Group 3/4/5）

`gen_reject_fixtures.py` 构造的每个材料只破坏**一个**命名装载约束，
并填充到 ≥4096/8192 字节以避开短读导致的选择器静默跳过：

| 材料 | 破坏的约束 | 本环境 UPX 5.3.2 的诊断（正则断言） |
|---|---|---|
| `neg-first-load-offset.elf` | 首个 PT_LOAD 的 `p_offset != 0`，不覆盖 ELF/Phdr 头 | `CantPackException: first PT_LOAD.p_offset != 0; try '--force-execve'` |
| `neg-bad-phdr-size.elf` | PT_LOAD 范围超出 EOF | `CantPackException: bad sizes Phdr[0]` |
| `neg-noncontiguous-phdr.elf` | `e_phoff != sizeof(Elf64_Ehdr)`（Phdr 不紧跟 Ehdr） | `CantPackException: bad e_phoff 0x80`（或 `non-contiguous Ehdr/Phdr`） |
| `neg-no-exec-load.elf` | ET_DYN 没有任何带 `PF_X` 的 PT_LOAD | `CantPackException: No PT_LOAD has (p_flags & PF_X)` |
| `neg-zero-phnum.elf` | `e_phnum == 0`，无程序头 | `CantPackException: 0==e_phnum` |
| `neg-bad-ehsize.elf` | `e_ehsize != sizeof(Elf64_Ehdr)` | `CantPackException: invalid Ehdr e_ehsize; try '--force-execve'` |
| `neg-not-elf.bin` | 无 ELF 魔数，无 packer 可认领 | `UnknownExecutableFormatException` |
| `neg-truncated-real.elf` | 真实 PIE 被截断，节头/段范围失效 | `CantPackException: bad e_shoff ...`（或 `bad e_phoff`/`bad PT_LOAD phdr`/`bad sizes Phdr`） |
| `et-rel.o`（构建产物） | ET_REL 可重定位目标，不是可执行装载布局 | `UnknownExecutableFormatException` |

Group 4：对已加壳文件再次 `upx`（不带 `--force`）必须拒绝
（`AlreadyPackedException`，退出码 2，无产物），而原加壳文件仍须通过 `-t`。

Group 5：用 `lib/tamper_packed.py` 翻转 PackHeader 校验区字节
（最后一个 `UPX!` 魔数 +8；不能随机翻中段字节——那可能落在段间填充，
对解压无影响）。篡改后 `upx -t` 与 `upx -d` **都必须非零退出并报告
corrupt/header corrupted**，证明完整性检查与脱壳路径对坏档的判定一致；
对照的干净档必须 `[OK]` 且脱壳逐字节还原。

## 设计原则

- **支持 = 全链路契约**：`upx` 压缩返回 0 只是第一道门；运行语义、完整性、
  可逆性任一失败，该布局即判失败。
- **拒绝必须清楚**：阴性用例同时断言退出码、指名诊断正则、无输出产物、
  输入 SHA-256 不变。
- **确定性**：夹具输出不含时间/PID/路径噪声；行为比较前用同名 `./<name>`
  归一化 `argv[0]`；Python 一律 `python3 -I` 运行。
- **本地可复现**：材料全部由仓库内源码与系统工具链生成；`work/` 已被
  `.gitignore` 忽略，可随时删除后由脚本重建。

最近一次完整运行（`RT_METHODS="default nrv2e lzma"`）：**327 项检查
全部通过**；默认方法矩阵（`default nrv2e`）为 **257 项全部通过**；
`ctest -R upx-elf-roundtrip` 通过。
