package manifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"unicode/utf8"
)

func validateManifestCBOR(root *cborValue) (ProgramManifest, error) {
	object, err := requireMap(root, "")
	if err != nil {
		return ProgramManifest{}, err
	}
	schema, err := requiredText(object, "schema", "")
	if err != nil {
		return ProgramManifest{}, err
	}
	if schema != manifestSchema {
		return ProgramManifest{}, newError(ErrorInvalidSchema, "/schema", "schema must be %q", manifestSchema)
	}
	version, err := requiredUint(object, "version", "", 0, 18446744073709551615)
	if err != nil {
		return ProgramManifest{}, err
	}
	if version != 1 {
		return ProgramManifest{}, newError(ErrorUnsupportedVersion, "/version", "unsupported program manifest version")
	}
	kind, err := requiredText(object, "kind", "")
	if err != nil {
		return ProgramManifest{}, err
	}
	if kind != "vod" && kind != "live" {
		return ProgramManifest{}, newError(ErrorInvalidSchema, "/kind", "kind must be vod or live")
	}
	allowed := map[string]bool{
		"schema": true, "version": true, "kind": true, "title": true,
		"description": true, "cover": true,
	}
	if kind == "vod" {
		allowed["videoSpec"] = true
		allowed["screenshots"] = true
		allowed["seeds"] = true
		allowed["video"] = true
		allowed["episodes"] = true
		allowed["seasons"] = true
	} else {
		allowed["source"] = true
	}
	if err := checkMapKeys(object, allowed, ""); err != nil {
		return ProgramManifest{}, err
	}

	title, err := requiredText(object, "title", "")
	if err != nil {
		return ProgramManifest{}, err
	}
	if err := validateTitleText(title, "/title"); err != nil {
		return ProgramManifest{}, err
	}
	description, err := requiredText(object, "description", "")
	if err != nil {
		return ProgramManifest{}, err
	}
	if len(description) > 65535 {
		return ProgramManifest{}, newError(ErrorInvalidSchema, "/description", "description exceeds 65535 UTF-8 bytes")
	}
	coverValue, err := requiredValue(object, "cover", "")
	if err != nil {
		return ProgramManifest{}, err
	}
	var cover Cover
	if kind == "vod" {
		cover, err = decodeCoverRef(coverValue, "/cover")
	} else {
		cover, err = decodeCover(coverValue, "/cover")
	}
	if err != nil {
		return ProgramManifest{}, err
	}
	manifest := ProgramManifest{
		Schema: schema, Version: 1, Kind: kind, Title: title,
		Description: description, Cover: cover,
	}
	if kind == "vod" {
		videoSpec, err := requiredText(object, "videoSpec", "")
		if err != nil {
			return ProgramManifest{}, err
		}
		manifest.VideoSpec = &videoSpec
		form, err := decodeVodForm(object)
		if err != nil {
			return ProgramManifest{}, err
		}
		if form.video != "" {
			manifest.Video = &form.video
		}
		manifest.Episodes = form.episodes
		manifest.Seasons = form.seasons
		screenshotsValue, err := requiredValue(object, "screenshots", "")
		if err != nil {
			return ProgramManifest{}, err
		}
		screenshots, err := decodeScreenshots(screenshotsValue, "/screenshots")
		if err != nil {
			return ProgramManifest{}, err
		}
		manifest.Screenshots = screenshots
		seedsValue, err := requiredValue(object, "seeds", "")
		if err != nil {
			return ProgramManifest{}, err
		}
		seeds, index, err := decodeSeeds(seedsValue, "/seeds", vodReferences(cover, screenshots, form.refs))
		if err != nil {
			return ProgramManifest{}, err
		}
		manifest.Seeds = seeds
		manifest.seedIndex = index
	} else {
		sourceValue, err := requiredValue(object, "source", "")
		if err != nil {
			return ProgramManifest{}, err
		}
		source, err := decodeLiveSource(sourceValue, "/source")
		if err != nil {
			return ProgramManifest{}, err
		}
		manifest.Source = &source
	}
	return manifest, nil
}

func requiredValue(object map[string]*cborValue, key, path string) (*cborValue, error) {
	value, exists := object[key]
	if !exists {
		return nil, newError(ErrorInvalidSchema, pointerChild(path, key), "required field is missing")
	}
	return value, nil
}

func requireMap(value *cborValue, path string) (map[string]*cborValue, error) {
	if value == nil || value.kind != cborMapKind {
		return nil, newError(ErrorInvalidSchema, path, "value must be a map")
	}
	object := make(map[string]*cborValue, len(value.object.entries))
	for _, entry := range value.object.entries {
		object[entry.key] = entry.value
	}
	return object, nil
}

func requireArray(value *cborValue, path string, minimum, maximum int) ([]*cborValue, error) {
	if value == nil || value.kind != cborArray {
		return nil, newError(ErrorInvalidSchema, path, "value must be an array")
	}
	if len(value.array) < minimum || len(value.array) > maximum {
		return nil, newError(ErrorInvalidSchema, path, "array length must be %d-%d", minimum, maximum)
	}
	return value.array, nil
}

func requiredText(object map[string]*cborValue, key, path string) (string, error) {
	value, err := requiredValue(object, key, path)
	if err != nil {
		return "", err
	}
	return requireText(value, pointerChild(path, key))
}

func requireText(value *cborValue, path string) (string, error) {
	if value == nil || value.kind != cborText {
		return "", newError(ErrorInvalidSchema, path, "value must be a text string")
	}
	if !utf8.ValidString(value.text) {
		return "", newError(ErrorInvalidCBOR, path, "text is not valid UTF-8")
	}
	return value.text, nil
}

func requiredUint(object map[string]*cborValue, key, path string, minimum, maximum uint64) (uint64, error) {
	value, err := requiredValue(object, key, path)
	if err != nil {
		return 0, err
	}
	return requireUint(value, pointerChild(path, key), minimum, maximum)
}

func requireUint(value *cborValue, path string, minimum, maximum uint64) (uint64, error) {
	if value == nil || value.kind != cborUint {
		return 0, newError(ErrorInvalidSchema, path, "value must be an unsigned integer")
	}
	if value.uint < minimum || value.uint > maximum {
		return 0, newError(ErrorInvalidSchema, path, "unsigned integer must be in range %d-%d", minimum, maximum)
	}
	return value.uint, nil
}

func requiredInteger(object map[string]*cborValue, key, path string, minimum, maximum int) (int, error) {
	value, err := requiredUint(object, key, path, uint64(minimum), uint64(maximum))
	if err != nil {
		return 0, err
	}
	return int(value), nil
}

func checkMapKeys(object map[string]*cborValue, allowed map[string]bool, path string) error {
	keys := make([]string, 0, len(object))
	for key := range object {
		if !allowed[key] {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	sort.Strings(keys)
	return newError(ErrorInvalidSchema, pointerChild(path, keys[0]), "unknown field")
}

func decodeCover(value *cborValue, path string) (Cover, error) {
	object, err := requireMap(value, path)
	if err != nil {
		return Cover{}, err
	}
	if err := checkMapKeys(object, map[string]bool{"mediaType": true, "data": true}, path); err != nil {
		return Cover{}, err
	}
	mediaType, err := requiredText(object, "mediaType", path)
	if err != nil {
		return Cover{}, err
	}
	if mediaType != "image/jpeg" && mediaType != "image/png" && mediaType != "image/webp" {
		return Cover{}, newError(ErrorInvalidSchema, path+"/mediaType", "unsupported cover media type")
	}
	dataValue, err := requiredValue(object, "data", path)
	if err != nil {
		return Cover{}, err
	}
	if dataValue.kind != cborBytes {
		return Cover{}, newError(ErrorInvalidSchema, path+"/data", "cover data must be a byte string")
	}
	if len(dataValue.bytes) == 0 {
		return Cover{}, newError(ErrorInvalidSchema, path+"/data", "cover data must not be empty")
	}
	return Cover{MediaType: mediaType, Data: append([]byte(nil), dataValue.bytes...)}, nil
}

func decodeCoverRef(value *cborValue, path string) (Cover, error) {
	object, err := requireMap(value, path)
	if err != nil {
		return Cover{}, err
	}
	if err := checkMapKeys(object, map[string]bool{"mediaType": true, "seedHash": true}, path); err != nil {
		return Cover{}, err
	}
	mediaType, err := requiredText(object, "mediaType", path)
	if err != nil {
		return Cover{}, err
	}
	if mediaType != "image/jpeg" && mediaType != "image/png" && mediaType != "image/webp" {
		return Cover{}, newError(ErrorInvalidSchema, path+"/mediaType", "unsupported cover media type")
	}
	seedHash, err := requiredSeedHash(object, path)
	if err != nil {
		return Cover{}, err
	}
	return Cover{MediaType: mediaType, SeedHash: seedHash}, nil
}

func decodeScreenshots(value *cborValue, path string) ([]Screenshot, error) {
	if value == nil || value.kind != cborArray {
		return nil, newError(ErrorInvalidSchema, path, "value must be an array")
	}
	screenshots := make([]Screenshot, 0, len(value.array))
	for index, item := range value.array {
		itemPath := path + "/" + strconv.Itoa(index)
		object, err := requireMap(item, itemPath)
		if err != nil {
			return nil, err
		}
		if err := checkMapKeys(object, map[string]bool{"mediaType": true, "seedHash": true}, itemPath); err != nil {
			return nil, err
		}
		mediaType, err := requiredText(object, "mediaType", itemPath)
		if err != nil {
			return nil, err
		}
		if mediaType != "image/jpeg" && mediaType != "image/png" && mediaType != "image/webp" {
			return nil, newError(ErrorInvalidSchema, itemPath+"/mediaType", "unsupported screenshot media type")
		}
		seedHash, err := requiredSeedHash(object, itemPath)
		if err != nil {
			return nil, err
		}
		screenshots = append(screenshots, Screenshot{MediaType: mediaType, SeedHash: seedHash})
	}
	return screenshots, nil
}

type seedReference struct {
	hash string
	path string
}

type vodForm struct {
	video    string
	episodes []Episode
	seasons  []Season
	refs     []seedReference
}

// validateTitleText 按作品标题同一规则校验季标题与集标题：
// 1–1024 UTF-8 字节且至少含一个非空白字符。
func validateTitleText(value string, path string) error {
	if len(value) == 0 || len(value) > 1024 || isAllWhitespace(value) {
		return newError(ErrorInvalidSchema, path, "title must contain 1-1024 UTF-8 bytes and a non-whitespace character")
	}
	return nil
}

func decodeEpisode(value *cborValue, path string) (Episode, seedReference, error) {
	object, err := requireMap(value, path)
	if err != nil {
		return Episode{}, seedReference{}, err
	}
	if err := checkMapKeys(object, map[string]bool{"video": true, "title": true}, path); err != nil {
		return Episode{}, seedReference{}, err
	}
	videoValue, err := requiredValue(object, "video", path)
	if err != nil {
		return Episode{}, seedReference{}, err
	}
	hash, err := seedHashText(videoValue, path+"/video")
	if err != nil {
		return Episode{}, seedReference{}, err
	}
	episode := Episode{Video: hash}
	if titleValue, ok := object["title"]; ok {
		title, err := requireText(titleValue, path+"/title")
		if err != nil {
			return Episode{}, seedReference{}, err
		}
		if err := validateTitleText(title, path+"/title"); err != nil {
			return Episode{}, seedReference{}, err
		}
		episode.Title = &title
	}
	return episode, seedReference{hash: hash, path: path + "/video"}, nil
}

func seedHashText(value *cborValue, path string) (string, error) {
	if value == nil || value.kind != cborText {
		return "", newError(ErrorInvalidSchema, path, "value must be a text string")
	}
	if !utf8.ValidString(value.text) {
		return "", newError(ErrorInvalidCBOR, path, "text is not valid UTF-8")
	}
	if !seedHashPattern.MatchString(value.text) {
		return "", newError(ErrorInvalidSchema, path, "seedHash must be 64 lowercase hexadecimal characters")
	}
	return value.text, nil
}

// decodeVodForm 按根键存在性三选一：video / episodes / seasons 必须且只能出现一个。
// 缺选或多选错误指向根；基数错误指向对应数组；单项错误指向实际位置。
func decodeVodForm(object map[string]*cborValue) (vodForm, error) {
	present := 0
	for _, key := range []string{"video", "episodes", "seasons"} {
		if _, ok := object[key]; ok {
			present++
		}
	}
	if present != 1 {
		return vodForm{}, newError(ErrorInvalidSchema, "", "exactly one of video, episodes, seasons is required")
	}
	if value, ok := object["video"]; ok {
		hash, err := seedHashText(value, "/video")
		if err != nil {
			return vodForm{}, err
		}
		return vodForm{video: hash, refs: []seedReference{{hash: hash, path: "/video"}}}, nil
	}
	if value, ok := object["episodes"]; ok {
		if value == nil || value.kind != cborArray {
			return vodForm{}, newError(ErrorInvalidSchema, "/episodes", "value must be an array")
		}
		if len(value.array) < 2 {
			return vodForm{}, newError(ErrorInvalidSchema, "/episodes", "episodes must contain at least two episodes")
		}
		episodes := make([]Episode, 0, len(value.array))
		refs := make([]seedReference, 0, len(value.array))
		for index, item := range value.array {
			episode, ref, err := decodeEpisode(item, "/episodes/"+strconv.Itoa(index))
			if err != nil {
				return vodForm{}, err
			}
			episodes = append(episodes, episode)
			refs = append(refs, ref)
		}
		return vodForm{episodes: episodes, refs: refs}, nil
	}
	value := object["seasons"]
	if value == nil || value.kind != cborArray {
		return vodForm{}, newError(ErrorInvalidSchema, "/seasons", "value must be an array")
	}
	if len(value.array) < 2 {
		return vodForm{}, newError(ErrorInvalidSchema, "/seasons", "seasons must contain at least two seasons")
	}
	seasons := make([]Season, 0, len(value.array))
	var refs []seedReference
	for seasonIndex, seasonValue := range value.array {
		seasonPath := "/seasons/" + strconv.Itoa(seasonIndex)
		seasonObject, err := requireMap(seasonValue, seasonPath)
		if err != nil {
			return vodForm{}, err
		}
		if err := checkMapKeys(seasonObject, map[string]bool{"title": true, "episodes": true}, seasonPath); err != nil {
			return vodForm{}, err
		}
		seasonTitle, err := requiredText(seasonObject, "title", seasonPath)
		if err != nil {
			return vodForm{}, err
		}
		if err := validateTitleText(seasonTitle, seasonPath+"/title"); err != nil {
			return vodForm{}, err
		}
		episodesValue, err := requiredValue(seasonObject, "episodes", seasonPath)
		if err != nil {
			return vodForm{}, err
		}
		if episodesValue == nil || episodesValue.kind != cborArray {
			return vodForm{}, newError(ErrorInvalidSchema, seasonPath+"/episodes", "value must be an array")
		}
		if len(episodesValue.array) < 1 {
			return vodForm{}, newError(ErrorInvalidSchema, seasonPath+"/episodes", "season must contain at least one episode")
		}
		season := Season{Title: seasonTitle, Episodes: make([]Episode, 0, len(episodesValue.array))}
		for episodeIndex, item := range episodesValue.array {
			episode, ref, err := decodeEpisode(item, seasonPath+"/episodes/"+strconv.Itoa(episodeIndex))
			if err != nil {
				return vodForm{}, err
			}
			season.Episodes = append(season.Episodes, episode)
			refs = append(refs, ref)
		}
		seasons = append(seasons, season)
	}
	return vodForm{seasons: seasons, refs: refs}, nil
}

func vodReferences(cover Cover, screenshots []Screenshot, videoRefs []seedReference) []seedReference {
	refs := []seedReference{{hash: cover.SeedHash, path: "/cover/seedHash"}}
	for index, screenshot := range screenshots {
		refs = append(refs, seedReference{hash: screenshot.SeedHash, path: "/screenshots/" + strconv.Itoa(index) + "/seedHash"})
	}
	return append(refs, videoRefs...)
}

// decodeSeeds 校验点播种子数组：每项是原始 Seed（长度为 32 的倍数），
// 其 SHA-256 必须等于被引用文件的 Seed Hash；种子按该哈希严格升序，
// 且与全部引用一一对应，不允许多余、缺失或重复。返回的索引以独立副本
// 建立，供 GetSeed 快照查询，调用方改写返回值不影响索引。
func decodeSeeds(value *cborValue, path string, refs []seedReference) ([][]byte, map[string][]byte, error) {
	if value == nil || value.kind != cborArray {
		return nil, nil, newError(ErrorInvalidSchema, path, "value must be an array")
	}
	referenced := make(map[string]bool, len(refs))
	for _, ref := range refs {
		referenced[ref.hash] = true
	}
	seeds := make([][]byte, 0, len(value.array))
	index := make(map[string][]byte, len(value.array))
	previous := ""
	for i, item := range value.array {
		itemPath := path + "/" + strconv.Itoa(i)
		if item == nil || item.kind != cborBytes {
			return nil, nil, newError(ErrorInvalidSchema, itemPath, "seed must be a byte string")
		}
		if len(item.bytes)%32 != 0 {
			return nil, nil, newError(ErrorInvalidSchema, itemPath, "seed length must be a multiple of 32")
		}
		sum := sha256.Sum256(item.bytes)
		hash := hex.EncodeToString(sum[:])
		if i > 0 && hash <= previous {
			return nil, nil, newError(ErrorInvalidSchema, itemPath, "seeds must be in strictly ascending seed hash order")
		}
		previous = hash
		if !referenced[hash] {
			return nil, nil, newError(ErrorInvalidSchema, itemPath, "seed is not referenced")
		}
		index[hash] = append([]byte(nil), item.bytes...)
		seeds = append(seeds, append([]byte(nil), item.bytes...))
	}
	for _, ref := range refs {
		if _, ok := index[ref.hash]; !ok {
			return nil, nil, newError(ErrorInvalidSchema, ref.path, "referenced seed hash has no seed")
		}
	}
	return seeds, index, nil
}

func decodeLiveSource(value *cborValue, path string) (LiveSource, error) {
	object, err := requireMap(value, path)
	if err != nil {
		return LiveSource{}, err
	}
	if err := checkMapKeys(object, map[string]bool{"transport": true, "sessionId": true, "streamId": true}, path); err != nil {
		return LiveSource{}, err
	}
	transport, err := requiredText(object, "transport", path)
	if err != nil {
		return LiveSource{}, err
	}
	if transport != "streamseed" {
		return LiveSource{}, newError(ErrorInvalidSchema, path+"/transport", "transport must be streamseed")
	}
	sessionID, err := requiredText(object, "sessionId", path)
	if err != nil {
		return LiveSource{}, err
	}
	if !sessionIDPattern.MatchString(sessionID) {
		return LiveSource{}, newError(ErrorInvalidSchema, path+"/sessionId", "invalid live session ID")
	}
	streamID, err := requiredText(object, "streamId", path)
	if err != nil {
		return LiveSource{}, err
	}
	if !seedHashPattern.MatchString(streamID) {
		return LiveSource{}, newError(ErrorInvalidSchema, path+"/streamId", "streamId must be 64 lowercase hexadecimal characters")
	}
	return LiveSource{Transport: transport, SessionID: sessionID, StreamID: streamID}, nil
}

func requiredManifestLanguage(object map[string]*cborValue, path string) (string, error) {
	language, err := requiredText(object, "language", path)
	if err != nil {
		return "", err
	}
	normalized, ok := normalizeLanguageTag(language)
	if !ok || normalized != language {
		return "", newError(ErrorInvalidLanguage, path+"/language", "language tag must use canonical v1 casing")
	}
	return language, nil
}

func requiredSeedHash(object map[string]*cborValue, path string) (string, error) {
	seedHash, err := requiredText(object, "seedHash", path)
	if err != nil {
		return "", err
	}
	if !seedHashPattern.MatchString(seedHash) {
		return "", newError(ErrorInvalidSchema, path+"/seedHash", "seedHash must be 64 lowercase hexadecimal characters")
	}
	return seedHash, nil
}

func isAllWhitespace(value string) bool {
	for _, current := range value {
		switch {
		case current >= 0x0009 && current <= 0x000d,
			current == 0x0020,
			current == 0x0085,
			current == 0x00a0,
			current == 0x1680,
			current >= 0x2000 && current <= 0x200a,
			current == 0x2028,
			current == 0x2029,
			current == 0x202f,
			current == 0x205f,
			current == 0x3000:
			continue
		default:
			return false
		}
	}
	return true
}

func programManifestCBOR(manifest ProgramManifest) *cborValue {
	cover := cborMapValue(map[string]*cborValue{
		"mediaType": cborTextValue(manifest.Cover.MediaType),
	})
	if manifest.Cover.Data != nil {
		cover.object.index["data"] = len(cover.object.entries)
		cover.object.entries = append(cover.object.entries, cborMapEntry{key: "data", keyBytes: canonicalCBOR(cborTextValue("data")), value: cborBytesValue(manifest.Cover.Data)})
	}
	if manifest.Cover.SeedHash != "" {
		cover.object.index["seedHash"] = len(cover.object.entries)
		cover.object.entries = append(cover.object.entries, cborMapEntry{key: "seedHash", keyBytes: canonicalCBOR(cborTextValue("seedHash")), value: cborTextValue(manifest.Cover.SeedHash)})
	}
	root := cborMapValue(map[string]*cborValue{
		"schema": cborTextValue(manifest.Schema), "version": cborModelInteger(manifest.Version),
		"kind": cborTextValue(manifest.Kind), "title": cborTextValue(manifest.Title),
		"description": cborTextValue(manifest.Description), "cover": cover,
	})
	if manifest.Screenshots != nil {
		screenshots := make([]*cborValue, 0, len(manifest.Screenshots))
		for _, screenshot := range manifest.Screenshots {
			screenshots = append(screenshots, cborMapValue(map[string]*cborValue{
				"mediaType": cborTextValue(screenshot.MediaType), "seedHash": cborTextValue(screenshot.SeedHash),
			}))
		}
		root.object.index["screenshots"] = len(root.object.entries)
		root.object.entries = append(root.object.entries, cborMapEntry{key: "screenshots", keyBytes: canonicalCBOR(cborTextValue("screenshots")), value: &cborValue{kind: cborArray, array: screenshots}})
	}
	if manifest.VideoSpec != nil {
		root.object.index["videoSpec"] = len(root.object.entries)
		root.object.entries = append(root.object.entries, cborMapEntry{key: "videoSpec", keyBytes: canonicalCBOR(cborTextValue("videoSpec")), value: cborTextValue(*manifest.VideoSpec)})
	}
	if manifest.Video != nil {
		root.object.index["video"] = len(root.object.entries)
		root.object.entries = append(root.object.entries, cborMapEntry{key: "video", keyBytes: canonicalCBOR(cborTextValue("video")), value: cborTextValue(*manifest.Video)})
	}
	if manifest.Episodes != nil {
		episodes := make([]*cborValue, 0, len(manifest.Episodes))
		for _, episode := range manifest.Episodes {
			episodes = append(episodes, episodeCBOR(episode))
		}
		root.object.index["episodes"] = len(root.object.entries)
		root.object.entries = append(root.object.entries, cborMapEntry{key: "episodes", keyBytes: canonicalCBOR(cborTextValue("episodes")), value: &cborValue{kind: cborArray, array: episodes}})
	}
	if manifest.Seasons != nil {
		seasons := make([]*cborValue, 0, len(manifest.Seasons))
		for _, season := range manifest.Seasons {
			episodes := make([]*cborValue, 0, len(season.Episodes))
			for _, episode := range season.Episodes {
				episodes = append(episodes, episodeCBOR(episode))
			}
			seasons = append(seasons, cborMapValue(map[string]*cborValue{
				"title":    cborTextValue(season.Title),
				"episodes": {kind: cborArray, array: episodes},
			}))
		}
		root.object.index["seasons"] = len(root.object.entries)
		root.object.entries = append(root.object.entries, cborMapEntry{key: "seasons", keyBytes: canonicalCBOR(cborTextValue("seasons")), value: &cborValue{kind: cborArray, array: seasons}})
	}
	if manifest.Seeds != nil {
		seeds := make([]*cborValue, 0, len(manifest.Seeds))
		for _, seed := range manifest.Seeds {
			seeds = append(seeds, cborBytesValue(seed))
		}
		root.object.index["seeds"] = len(root.object.entries)
		root.object.entries = append(root.object.entries, cborMapEntry{key: "seeds", keyBytes: canonicalCBOR(cborTextValue("seeds")), value: &cborValue{kind: cborArray, array: seeds}})
	}
	if manifest.Source != nil {
		root.object.index["source"] = len(root.object.entries)
		root.object.entries = append(root.object.entries, cborMapEntry{key: "source", keyBytes: canonicalCBOR(cborTextValue("source")), value: cborMapValue(map[string]*cborValue{
			"transport": cborTextValue(manifest.Source.Transport), "sessionId": cborTextValue(manifest.Source.SessionID),
			"streamId": cborTextValue(manifest.Source.StreamID),
		})})
	}
	return root
}

// episodeCBOR 编码一集对象；Title 为 nil 时省略 title 键，非 nil 时原样写入。
func episodeCBOR(episode Episode) *cborValue {
	object := cborMapValue(map[string]*cborValue{"video": cborTextValue(episode.Video)})
	if episode.Title != nil {
		object.object.index["title"] = len(object.object.entries)
		object.object.entries = append(object.object.entries, cborMapEntry{key: "title", keyBytes: canonicalCBOR(cborTextValue("title")), value: cborTextValue(*episode.Title)})
	}
	return object
}

func cborModelInteger(value int) *cborValue {
	if value < 0 {
		return &cborValue{kind: cborNegative, uint: uint64(-(value + 1)) + 1}
	}
	return cborUintValue(uint64(value))
}

// Encode 验证节目单模型并返回确定性 CBOR 字节。
func Encode(manifest ProgramManifest) ([]byte, error) {
	root := programManifestCBOR(manifest)
	if _, err := validateManifestCBOR(root); err != nil {
		return nil, err
	}
	return canonicalCBOR(root), nil
}

// Decode 严格验证原字节并返回已验证的节目单模型。
func Decode(data []byte) (ProgramManifest, error) {
	root, nonCanonical, err := parseCBORDocument(data)
	if err != nil {
		return ProgramManifest{}, err
	}
	manifest, err := validateManifestCBOR(root)
	if err != nil {
		return ProgramManifest{}, err
	}
	canonical := canonicalCBOR(root)
	if nonCanonical || !bytes.Equal(canonical, data) {
		return ProgramManifest{}, newError(ErrorNonCanonical, "", "manifest bytes are not deterministic CBOR")
	}
	return manifest, nil
}
