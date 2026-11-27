# ProgramManifestProtocol 节目单 v1 实施细则

ProgramManifestProtocol 定义 Aunel 和 Publish 共用的两种节目单。静态节目单通过 Seed Hash 引用视频、音轨和字幕文件。直播节目单通过会话 ID 和轨道 ID 引用 StreamSeed 媒体，多语言轨道与同一场直播同步。发布者把节目单推送给平台，读者可以先看到标题、简介、封面和轨道列表，再按需取节目体。

本文定义待实施的 SDK 契约。Go 和 TypeScript 均须完整实现两种节目单，并通过跨语言字节互验。SDK 可在本仓独立实施，无需等待 Aunel、Publish、BitFSCollector 或直播接收端改造。协议细节以本文为准。

## 1. 共用文件格式

两种节目单使用确定性 CBOR，传输类型为 `application/cbor`。根值为 CBOR map，由 `schema`、`version` 和 `kind` 标识协议、版本和节目类型。

| 字段 | 规则 |
| --- | --- |
| `schema` | 固定为 `"bsv8.program-manifest"`。 |
| `version` | CBOR 无符号整数 `1`。 |
| `kind` | `"vod"` 表示静态节目单，`"live"` 表示直播节目单。 |
| `title` | 标题，1–1024 UTF-8 字节，至少包含一个非空白字符。 |
| `description` | 简介，0–65535 UTF-8 字节。没有简介时写空字符串。 |
| `cover` | 内嵌封面，包含 `mediaType` 和 `data`。类型允许 `image/jpeg`、`image/png`、`image/webp`。`data` 是非空 CBOR 字节串（`bstr`），内容是图片文件原始字节。 |

共用字段全部必填。静态单另有必填的 `parts`，直播单另有必填的 `source` 和 `tracks`。所有对象编码为文本键的 CBOR map，只能出现本细则定义的字段，字段名区分大小写。除封面 `data` 外，所有字符串字段均使用 UTF-8 文本串（`tstr`），包括 Seed Hash。数值字段使用无符号整数。v1 只允许这些类型及数组和 map。拒绝重复键、错误的 CBOR 类型、无效 UTF-8 和尾随字节。标题的空白判断使用以下码位集合：U+0009–000D、U+0020、U+0085、U+00A0、U+1680、U+2000–200A、U+2028–2029、U+202F、U+205F、U+3000。SDK 只检查标题是否全空白，保留有效标题和简介的原始字符。

编码遵循 RFC 8949 第 4.2.1 节。整数和长度使用最短表示，map、数组、字节串和文本串均使用确定长度。map 键按键的规范 CBOR 编码字节做字典序排列，数组保持声明顺序，文本保留原码位。解码时按实际输入长度检查各 CBOR 项，声明长度超出剩余字节时返回截断错误，再验证字段和规范字节。遇到重复键或无效 UTF-8 直接拒绝。非最短表示、不定长编码和乱序 map 即使能解析也必须拒绝。下文使用 CBOR 诊断表示法，`h'…'` 表示字节串，网页编辑器通过 SDK 生成提交字节。 [RFC 8949 §4.2.1](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2.1)

Go 的封面 `data` 使用 `[]byte`，TypeScript 使用 `Uint8Array`。SDK 校验声明类型、字节串类型和非空。协议和两端 SDK 均不设封面或整份节目单的固定大小上限。封面大小由用户自行调节，图像解码与展示由宿主负责。

## 2. 语言标签与轨道

音轨和字幕共用同一语言字段 `language`。v1 采用 BCP 47 中便于两端一致实现的子集 `language[-Script][-REGION]`。主语言为 2–3 个 ASCII 字母，文字为可选的 4 个 ASCII 字母，地区为可选的 2 个 ASCII 字母或 3 位 ASCII 数字。规范写法为主语言小写、文字首字母大写、字母地区全大写，例如 `en`、`zh-Hans`、`zh-Hant-TW`、`es-419`。语言未知写 `und`，它只能单独出现。v1 按该语法校验，无需查询语言注册表，也不做别名替换。下划线、前后空白、变体、扩展和私用标签均超出 v1 格式。 [RFC 5646](https://www.rfc-editor.org/rfc/rfc5646)

网页编辑器可用 `normalizeLanguageTag` 将有效结构的输入统一大小写，例如 `ZH-hans-cn` 转成 `zh-Hans-CN`。编码和解码入口要求字段本身已经是规范写法。每个音轨和字幕轨都有自己的 `id`，同语言可以有多条轨道。平台可以用语言标签做筛选，默认选择、匹配回退和字幕是否自动开启由宿主和用户设置决定。

本文所有节目分段 ID 和轨道 ID 使用 `^[a-z0-9][a-z0-9_-]{0,63}$`。ID 按下文指定的范围唯一，供播放器选择和宿主绑定。

## 3. 静态节目单

`parts` 包含 1–64 个按数组顺序播放的分段，单视频写一个分段。每段有四个必填字段。

| 字段 | 规则 |
| --- | --- |
| `id` | 分段 ID，在整份节目单内唯一。 |
| `video` | 1–16 条清晰度版本。每条含 `id`、`width`、`height`、`mediaType`、`seedHash`。宽和高均为 1–16384 的整数。同一分段内宽高组合不可重复。 |
| `audio` | 0–32 条独立音轨。每条含 `id`、`language`、`mediaType`、`seedHash`。 |
| `subtitles` | 0–32 条字幕轨。每条含 `id`、`language`、`mediaType`、`seedHash`。 |

分段内的所有轨道共用一个 ID 命名空间。不同段可以复用轨道 ID。文件路径由宿主通过 BitFS 解析，`seedHash` 为对应完整文件的 MasterSeed Seed Hash，使用 64 位小写十六进制。视频允许 `video/mp4`、`video/webm`。音频允许 `audio/mp4`、`audio/webm`、`audio/mpeg`。字幕使用 `text/vtt`，宿主按 WebVTT 读取。

同一分段的各清晰度文件描述同一段画面，音轨和字幕使用该段起点为时间零点。发布者负责对齐，SDK 校验引用和字段。视频文件可以自带音轨。用户切到独立音轨时，宿主只播放选中的音轨。

```text
{
  "schema": "bsv8.program-manifest",
  "version": 1,
  "kind": "vod",
  "title": "城市夜景",
  "description": "两种清晰度，一条独立音轨和一条字幕",
  "cover": {
    "mediaType": "image/png",
    "data": h'89504e470d0a1a0a0000000d4948445200000001000000010802000000907753de0000000c49444154789c635073480000015600c773c3438a0000000049454e44ae426082'
  },
  "parts": [
    {
      "id": "main",
      "video": [
        {"id": "1080p", "width": 1920, "height": 1080, "mediaType": "video/mp4", "seedHash": "1111111111111111111111111111111111111111111111111111111111111111"},
        {"id": "720p", "width": 1280, "height": 720, "mediaType": "video/mp4", "seedHash": "2222222222222222222222222222222222222222222222222222222222222222"}
      ],
      "audio": [
        {"id": "ja-main", "language": "ja", "mediaType": "audio/mp4", "seedHash": "3333333333333333333333333333333333333333333333333333333333333333"}
      ],
      "subtitles": [
        {"id": "zh-sub", "language": "zh-Hans", "mediaType": "text/vtt", "seedHash": "4444444444444444444444444444444444444444444444444444444444444444"}
      ]
    }
  ]
}
```

示例 Seed Hash 用于说明字段形状，实际发布填入各文件入库后取得的值。

## 4. 直播节目单

`source` 和 `tracks` 都是必填对象。

| 字段 | 规则 |
| --- | --- |
| `source.transport` | 固定 `"streamseed"`，指媒体传输方式。 |
| `source.sessionId` | 发布宿主分配的直播会话 ID，格式为 `^live_[A-Za-z0-9_-]{1,96}$`，区分大小写。SDK 校验形状，宿主负责在共享目录内保证唯一并建立可用绑定。 |
| `tracks.video` | 1–16 个视频轨。每项含 `id`、`width`、`height`，宽高规则与静态单相同，宽高组合唯一。 |
| `tracks.audio` | 0–32 个音轨，每项含 `id`、`language`。 |
| `tracks.subtitles` | 0–32 个字幕轨，每项含 `id`、`language`。 |

轨道 ID 在整个直播节目单内唯一。宿主用 `(sessionId, trackId)` 解析真实媒体轨道。音轨和字幕都可以在同一场直播按语言切换，宿主负责将轨道绑定到共同的媒体时间线。节目单只携带会话和轨道标识。底层继续使用现有 StreamSeed 对象、节点引用、校验和采购流程。旧 StreamSeed 的 `ProgramInfo` 是传输层对象，和本节的发布节目单使用各自的编解码入口。 [StreamSeed v1 消息定义](../spec/v1/wire-messages.cddl)

```text
{
  "schema": "bsv8.program-manifest",
  "version": 1,
  "kind": "live",
  "title": "城市夜景直播",
  "description": "",
  "cover": {
    "mediaType": "image/png",
    "data": h'89504e470d0a1a0a0000000d4948445200000001000000010802000000907753de0000000c49444154789c635073480000015600c773c3438a0000000049454e44ae426082'
  },
  "source": {"transport": "streamseed", "sessionId": "live_city_walk_01"},
  "tracks": {
    "video": [{"id": "main", "width": 1920, "height": 1080}],
    "audio": [{"id": "ja-main", "language": "ja"}, {"id": "en-main", "language": "en"}],
    "subtitles": [{"id": "zh-sub", "language": "zh-Hans"}]
  }
}
```

直播节目单从发布到停播保持相同的字节。直播状态、节目回放入口以及会话到真实轨道的绑定由宿主管理。首版 SDK 无需实现直播注册、推流、同步、归档、转码或购买。停播后是否额外生成静态文件，以及如何关联到原帖，留在产品接入中确定。

## 5. SDK 实施边界

在本仓新增 Go 的 `manifest/` 包和 TypeScript 的 `typescript/src/manifest/` 模块。Go 复用当前模块，TypeScript 在现有包增加 `./manifest` 子路径导出并将编译产物纳入包清单。原入口和已发布包身份仍供现有 StreamSeed 调用方使用。代码如需引用旧协议，使用命名区分新 `ProgramManifest` 与旧 `ProgramInfo`。本次交付包含代码、使用说明和两端互验。SDK 包发布和 Go 模块路径迁移另行处理。

| Go | TypeScript | 行为 |
| --- | --- | --- |
| `Encode(manifest)` | `encodeProgramManifest(manifest)` | 验证模型并返回确定性 CBOR 字节。 |
| `Decode(bytes)` | `decodeProgramManifest(bytes)` | 严格验证原字节，返回 `vod` 或 `live` 的已验证模型。 |
| `NormalizeLanguageTag(tag)` | `normalizeLanguageTag(tag)` | 按第 2 节处理语言标签大小写，无效结构返回错误。 |

模型用 `kind` 区分分支。两端都验证每层的必填字段，Go 不依赖结构体零值区分缺失字段，TypeScript 的运行时校验接收未信任输入。实现无需访问钱包、网络、文件系统或主机语言环境。文件解码错误提供稳定的 `code` 和 JSON Pointer `path`，文件整体错误的路径为空字符串。应用可据此定位网页编辑器里的错误字段。

| 错误码 | 触发条件 |
| --- | --- |
| `INVALID_CBOR` | CBOR 截断、编码结构错误、文本串包含无效 UTF-8、map 中有重复键或根值后有尾随字节。 |
| `INVALID_SCHEMA` | 根值不是对象，或字段类型、键、必填项、格式值、长度、数量、唯一性不符合契约。 |
| `UNSUPPORTED_VERSION` | 正确的 `schema` 下，整数版本号不受支持。 |
| `INVALID_LANGUAGE` | 语言结构有误，或节目单中的语言标签未按规范大小写书写。直接调用语言归一化工具时路径为空。 |
| `NON_CANONICAL` | 可表示有效字段的 CBOR 使用了非最短整数或长度、非确定长度或未按规范排序的 map 键。 |

先校验 CBOR 结构，再校验协议标识及版本，再检查业务字段，最后校验规范字节。单条验收反例只引入一处故障，多处错误时调用方可先修正 SDK 返回的一处。重复键挂在重复的键路径上。轨道 ID、分段 ID 或分辨率重复时挂在后出现的条目上。

## 6. 发布接入契约

Aunel 和 Publish 对两类节目使用同一份提交结果和发布索引。两端既能在网页编辑节目单，也能提交现成节目单。宿主先验证并持久保存节目单原文件，再走 Publish 的作者签名和广播。转为已发布前，索引必须同时确认发布记录有效、记录引用的节目单已经保存并可读取。只上传了节目单，或只有链记录但节目单还没到，均保持未完成，可以补交或接回原发布。读取列表和播放页时直接从平台读取节目单，节目体随后按静态或直播方式获取。

现有 Publish MAP 的 `content` 指向 BitFS Seed Hash。本节提出的是产品接入约束，实际接入前需单独定下两类新节目单如何绑定作者与同一条 Publish 记录，以及 BitFSCollector 是否持久保存节目单原文件。新直播单的 `source.sessionId` 保持会话标识语义。SDK 不依赖这些服务端决定。 [Publish 发布协议](../../BSV8_Engineering/docs/Publish/README.md)

## 7. 独立验收

在工程仓 `parity/ProgramManifestProtocol/` 放新的互验运行器及固定向量，命令为 `pnpm run parity:program-manifest`。沿用工程仓的日志目录与产物约定。互验只比较真实 Go 和 TypeScript SDK 的输入输出，固定向量覆盖以下场景。

1. 静态单包含多个分段，至少一段有两种清晰度、两条同语言音轨和至少一条其他语言字幕。直播单同时含多语言音轨和字幕。两端对同一结构编码出的字节一致，并各自解码对方的字节。
2. 覆盖两类单据音轨和字幕均为空、必填项缺失、分段与轨道 ID 作用域、分辨率冲突、视频和音轨的类型限制、封面字节串类型和空封面、Seed Hash 格式、直播单额外写入 `seedHash`、会话 ID 格式、未知版本及静态与直播分支字段混用。对非法输入比较错误码与路径。
3. 覆盖语言规范化 `ZH-hans-cn → zh-Hans-CN`、`EN-us → en-US`、`es-419 → es-419`、`und → und`，以及 `en_US`、`zh--CN`、`und-US` 和带空白标签的拒绝。同一语言的两条不同 ID 轨道均保留。
4. 覆盖重复键、截断、无效 UTF-8、非最短整数和长度、不定长容器、乱序 map 键及尾随字节。增加 Unicode、引号和换行的有效样例。对静态和直播各生成一份封面超过 2 MiB、包含零字节和非 UTF-8 字节的有效样例，检查两端编码字节一致，互相解码后封面逐字节还原。大封面样例由运行器生成，固定语料无需存储大文件。
5. 同时运行原 `pnpm run parity:streamseed`。新 SDK 的构建应通过浏览器打包检查，包文件应能解析 `./manifest` 子路径。运行命令和中文使用示例同步补到仓库 README。

实施完成的判据是两类节目单均通过字节互验及错误分类检查，现有 StreamSeed 互验继续通过。平台双向发布、直播多轨同步和真实回放属于后续产品 E2E。
