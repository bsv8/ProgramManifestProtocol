package manifest

// ProgramManifest 是静态或直播节目单。Kind 决定点播三选一视频引用（Video、
// Episodes、Seasons 恰有其一）还是直播 Source。
// 编码时 nil 切片表示字段缺失；空切片表示已声明的空数组。
// 点播使用 SeedHash 引用封面、截图与视频，并在 Seeds 中按 Seed Hash
// 升序携带每个被引用文件的原始 Seed；直播使用内嵌封面与单媒体源。
type ProgramManifest struct {
	Schema      string       `json:"schema"`
	Version     int          `json:"version"`
	Kind        string       `json:"kind"`
	Title       string       `json:"title"`
	Description string       `json:"description"`
	VideoSpec   *string      `json:"videoSpec,omitempty"`
	Cover       Cover        `json:"cover"`
	Screenshots []Screenshot `json:"screenshots,omitempty"`
	Video       *string      `json:"video,omitempty"`
	Episodes    []Episode    `json:"episodes,omitempty"`
	Seasons     []Season     `json:"seasons,omitempty"`
	Seeds       [][]byte     `json:"seeds,omitempty"`
	Source      *LiveSource  `json:"source,omitempty"`

	seedIndex map[string][]byte
}

// GetSeed 按正文 Seed Hash 查询原始 Seed 字节副本。
// 仅严格解码得到的点播单建立索引；未命中（含直播、未解码模型
// 与格式不合法的查询键）返回 nil, false。
func (m ProgramManifest) GetSeed(seedHash string) ([]byte, bool) {
	seed, ok := m.seedIndex[seedHash]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), seed...), true
}

// Cover 是封面。直播使用 Data 保存图片文件原始字节；
// 点播使用 SeedHash 引用图片文件，原始 Seed 位于 Seeds 中。
type Cover struct {
	MediaType string `json:"mediaType"`
	Data      []byte `json:"data,omitempty"`
	SeedHash  string `json:"seedHash,omitempty"`
}

// Episode 是多集或季内的一集：Video 是完整视频文件的 Seed Hash，
// Title 选填；nil 表示省略 title 键，展示端按位置显示集号。
type Episode struct {
	Video string  `json:"video"`
	Title *string `json:"title,omitempty"`
}

// Season 是多季形态的一季：Title 必填，Episodes 至少一集。
type Season struct {
	Title    string    `json:"title"`
	Episodes []Episode `json:"episodes"`
}

// Screenshot 是点播的一张截图引用。
type Screenshot struct {
	MediaType string `json:"mediaType"`
	SeedHash  string `json:"seedHash"`
}

// LiveSource 标识直播会话使用的单媒体源。StreamID 是完整 StreamSeed
// ProgramInfo 的 MasterSeed Seed Hash，64 位小写十六进制。
type LiveSource struct {
	Transport string `json:"transport"`
	SessionID string `json:"sessionId"`
	StreamID  string `json:"streamId"`
}
