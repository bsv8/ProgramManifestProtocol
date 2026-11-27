package manifest

// ProgramManifest 是静态或直播节目单。Kind 决定使用 Parts 还是 Source/Tracks。
// 编码时 nil 切片表示字段缺失；空切片表示已声明的空数组。
type ProgramManifest struct {
	Schema      string      `json:"schema"`
	Version     int         `json:"version"`
	Kind        string      `json:"kind"`
	Title       string      `json:"title"`
	Description string      `json:"description"`
	Cover       Cover       `json:"cover"`
	Parts       []Part      `json:"parts,omitempty"`
	Source      *LiveSource `json:"source,omitempty"`
	Tracks      *LiveTracks `json:"tracks,omitempty"`
}

// Cover 是内嵌封面。Data 保存图片文件原始字节。
type Cover struct {
	MediaType string `json:"mediaType"`
	Data      []byte `json:"data"`
}

// Part 是按数组顺序播放的静态节目分段。
type Part struct {
	ID        string     `json:"id"`
	Video     []Video    `json:"video"`
	Audio     []Audio    `json:"audio"`
	Subtitles []Subtitle `json:"subtitles"`
}

// Video 是静态分段的一条清晰度版本。
type Video struct {
	ID        string `json:"id"`
	Width     int    `json:"width"`
	Height    int    `json:"height"`
	MediaType string `json:"mediaType"`
	SeedHash  string `json:"seedHash"`
}

// Audio 是静态分段的独立音轨。
type Audio struct {
	ID        string `json:"id"`
	Language  string `json:"language"`
	MediaType string `json:"mediaType"`
	SeedHash  string `json:"seedHash"`
}

// Subtitle 是静态分段的 WebVTT 字幕轨。
type Subtitle struct {
	ID        string `json:"id"`
	Language  string `json:"language"`
	MediaType string `json:"mediaType"`
	SeedHash  string `json:"seedHash"`
}

// LiveSource 标识直播会话使用的媒体传输。
type LiveSource struct {
	Transport string `json:"transport"`
	SessionID string `json:"sessionId"`
}

// LiveTracks 是整场直播共享的轨道集合。
type LiveTracks struct {
	Video     []LiveVideo    `json:"video"`
	Audio     []LiveAudio    `json:"audio"`
	Subtitles []LiveSubtitle `json:"subtitles"`
}

// LiveVideo 是直播视频轨；宿主通过 sessionId 和 id 解析媒体。
type LiveVideo struct {
	ID     string `json:"id"`
	Width  int    `json:"width"`
	Height int    `json:"height"`
}

// LiveAudio 是直播音轨。
type LiveAudio struct {
	ID       string `json:"id"`
	Language string `json:"language"`
}

// LiveSubtitle 是直播字幕轨。
type LiveSubtitle struct {
	ID       string `json:"id"`
	Language string `json:"language"`
}
