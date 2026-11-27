package manifest

import (
	"bytes"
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
		allowed["parts"] = true
	} else {
		allowed["source"] = true
		allowed["tracks"] = true
	}
	if err := checkMapKeys(object, allowed, ""); err != nil {
		return ProgramManifest{}, err
	}

	title, err := requiredText(object, "title", "")
	if err != nil {
		return ProgramManifest{}, err
	}
	if len(title) == 0 || len(title) > 1024 || isAllWhitespace(title) {
		return ProgramManifest{}, newError(ErrorInvalidSchema, "/title", "title must contain 1-1024 UTF-8 bytes and a non-whitespace character")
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
	cover, err := decodeCover(coverValue, "/cover")
	if err != nil {
		return ProgramManifest{}, err
	}
	manifest := ProgramManifest{
		Schema: schema, Version: 1, Kind: kind, Title: title,
		Description: description, Cover: cover,
	}
	if kind == "vod" {
		partsValue, err := requiredValue(object, "parts", "")
		if err != nil {
			return ProgramManifest{}, err
		}
		parts, err := decodeParts(partsValue, "/parts")
		if err != nil {
			return ProgramManifest{}, err
		}
		manifest.Parts = parts
	} else {
		sourceValue, err := requiredValue(object, "source", "")
		if err != nil {
			return ProgramManifest{}, err
		}
		source, err := decodeLiveSource(sourceValue, "/source")
		if err != nil {
			return ProgramManifest{}, err
		}
		tracksValue, err := requiredValue(object, "tracks", "")
		if err != nil {
			return ProgramManifest{}, err
		}
		tracks, err := decodeLiveTracks(tracksValue, "/tracks")
		if err != nil {
			return ProgramManifest{}, err
		}
		manifest.Source = &source
		manifest.Tracks = &tracks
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

func decodeParts(value *cborValue, path string) ([]Part, error) {
	items, err := requireArray(value, path, 1, 64)
	if err != nil {
		return nil, err
	}
	parts := make([]Part, 0, len(items))
	partIDs := make(map[string]bool, len(items))
	for index, item := range items {
		itemPath := path + "/" + strconv.Itoa(index)
		part, err := decodePart(item, itemPath)
		if err != nil {
			return nil, err
		}
		if partIDs[part.ID] {
			return nil, newError(ErrorInvalidSchema, itemPath+"/id", "duplicate part ID")
		}
		partIDs[part.ID] = true
		parts = append(parts, part)
	}
	return parts, nil
}

func decodePart(value *cborValue, path string) (Part, error) {
	object, err := requireMap(value, path)
	if err != nil {
		return Part{}, err
	}
	if err := checkMapKeys(object, map[string]bool{"id": true, "video": true, "audio": true, "subtitles": true}, path); err != nil {
		return Part{}, err
	}
	id, err := requiredIdentifier(object, "id", path)
	if err != nil {
		return Part{}, err
	}
	videoValue, err := requiredValue(object, "video", path)
	if err != nil {
		return Part{}, err
	}
	video, err := decodeStaticVideos(videoValue, path+"/video")
	if err != nil {
		return Part{}, err
	}
	audioValue, err := requiredValue(object, "audio", path)
	if err != nil {
		return Part{}, err
	}
	audio, err := decodeStaticAudio(audioValue, path+"/audio")
	if err != nil {
		return Part{}, err
	}
	subtitlesValue, err := requiredValue(object, "subtitles", path)
	if err != nil {
		return Part{}, err
	}
	subtitles, err := decodeStaticSubtitles(subtitlesValue, path+"/subtitles")
	if err != nil {
		return Part{}, err
	}
	trackIDs := make(map[string]bool, len(video)+len(audio)+len(subtitles))
	for index, item := range video {
		if err := registerTrackID(trackIDs, item.ID, path+"/video/"+strconv.Itoa(index)); err != nil {
			return Part{}, err
		}
	}
	for index, item := range audio {
		if err := registerTrackID(trackIDs, item.ID, path+"/audio/"+strconv.Itoa(index)); err != nil {
			return Part{}, err
		}
	}
	for index, item := range subtitles {
		if err := registerTrackID(trackIDs, item.ID, path+"/subtitles/"+strconv.Itoa(index)); err != nil {
			return Part{}, err
		}
	}
	return Part{ID: id, Video: video, Audio: audio, Subtitles: subtitles}, nil
}

func decodeStaticVideos(value *cborValue, path string) ([]Video, error) {
	items, err := requireArray(value, path, 1, 16)
	if err != nil {
		return nil, err
	}
	videos := make([]Video, 0, len(items))
	resolutions := make(map[[2]int]bool, len(items))
	for index, item := range items {
		itemPath := path + "/" + strconv.Itoa(index)
		object, err := requireMap(item, itemPath)
		if err != nil {
			return nil, err
		}
		if err := checkMapKeys(object, map[string]bool{"id": true, "width": true, "height": true, "mediaType": true, "seedHash": true}, itemPath); err != nil {
			return nil, err
		}
		id, err := requiredIdentifier(object, "id", itemPath)
		if err != nil {
			return nil, err
		}
		width, err := requiredInteger(object, "width", itemPath, 1, 16384)
		if err != nil {
			return nil, err
		}
		height, err := requiredInteger(object, "height", itemPath, 1, 16384)
		if err != nil {
			return nil, err
		}
		resolution := [2]int{width, height}
		if resolutions[resolution] {
			return nil, newError(ErrorInvalidSchema, itemPath, "duplicate video resolution")
		}
		resolutions[resolution] = true
		mediaType, err := requiredText(object, "mediaType", itemPath)
		if err != nil {
			return nil, err
		}
		if mediaType != "video/mp4" && mediaType != "video/webm" {
			return nil, newError(ErrorInvalidSchema, itemPath+"/mediaType", "unsupported video media type")
		}
		seedHash, err := requiredSeedHash(object, itemPath)
		if err != nil {
			return nil, err
		}
		videos = append(videos, Video{ID: id, Width: width, Height: height, MediaType: mediaType, SeedHash: seedHash})
	}
	return videos, nil
}

func decodeStaticAudio(value *cborValue, path string) ([]Audio, error) {
	items, err := requireArray(value, path, 0, 32)
	if err != nil {
		return nil, err
	}
	audio := make([]Audio, 0, len(items))
	for index, item := range items {
		itemPath := path + "/" + strconv.Itoa(index)
		object, err := requireMap(item, itemPath)
		if err != nil {
			return nil, err
		}
		if err := checkMapKeys(object, map[string]bool{"id": true, "language": true, "mediaType": true, "seedHash": true}, itemPath); err != nil {
			return nil, err
		}
		track, err := decodeStaticFileTrack(object, itemPath, "audio")
		if err != nil {
			return nil, err
		}
		audio = append(audio, Audio(track))
	}
	return audio, nil
}

func decodeStaticSubtitles(value *cborValue, path string) ([]Subtitle, error) {
	items, err := requireArray(value, path, 0, 32)
	if err != nil {
		return nil, err
	}
	subtitles := make([]Subtitle, 0, len(items))
	for index, item := range items {
		itemPath := path + "/" + strconv.Itoa(index)
		object, err := requireMap(item, itemPath)
		if err != nil {
			return nil, err
		}
		if err := checkMapKeys(object, map[string]bool{"id": true, "language": true, "mediaType": true, "seedHash": true}, itemPath); err != nil {
			return nil, err
		}
		track, err := decodeStaticFileTrack(object, itemPath, "subtitle")
		if err != nil {
			return nil, err
		}
		subtitles = append(subtitles, Subtitle(track))
	}
	return subtitles, nil
}

type staticFileTrack struct {
	ID        string
	Language  string
	MediaType string
	SeedHash  string
}

func decodeStaticFileTrack(object map[string]*cborValue, path, kind string) (staticFileTrack, error) {
	id, err := requiredIdentifier(object, "id", path)
	if err != nil {
		return staticFileTrack{}, err
	}
	language, err := requiredManifestLanguage(object, path)
	if err != nil {
		return staticFileTrack{}, err
	}
	mediaType, err := requiredText(object, "mediaType", path)
	if err != nil {
		return staticFileTrack{}, err
	}
	valid := mediaType == "text/vtt"
	if kind == "audio" {
		valid = mediaType == "audio/mp4" || mediaType == "audio/webm" || mediaType == "audio/mpeg"
	}
	if !valid {
		return staticFileTrack{}, newError(ErrorInvalidSchema, path+"/mediaType", "unsupported %s media type", kind)
	}
	seedHash, err := requiredSeedHash(object, path)
	if err != nil {
		return staticFileTrack{}, err
	}
	return staticFileTrack{ID: id, Language: language, MediaType: mediaType, SeedHash: seedHash}, nil
}

func decodeLiveSource(value *cborValue, path string) (LiveSource, error) {
	object, err := requireMap(value, path)
	if err != nil {
		return LiveSource{}, err
	}
	if err := checkMapKeys(object, map[string]bool{"transport": true, "sessionId": true}, path); err != nil {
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
	return LiveSource{Transport: transport, SessionID: sessionID}, nil
}

func decodeLiveTracks(value *cborValue, path string) (LiveTracks, error) {
	object, err := requireMap(value, path)
	if err != nil {
		return LiveTracks{}, err
	}
	if err := checkMapKeys(object, map[string]bool{"video": true, "audio": true, "subtitles": true}, path); err != nil {
		return LiveTracks{}, err
	}
	videoValue, err := requiredValue(object, "video", path)
	if err != nil {
		return LiveTracks{}, err
	}
	video, err := decodeLiveVideos(videoValue, path+"/video")
	if err != nil {
		return LiveTracks{}, err
	}
	audioValue, err := requiredValue(object, "audio", path)
	if err != nil {
		return LiveTracks{}, err
	}
	audio, err := decodeLiveAudio(audioValue, path+"/audio")
	if err != nil {
		return LiveTracks{}, err
	}
	subtitlesValue, err := requiredValue(object, "subtitles", path)
	if err != nil {
		return LiveTracks{}, err
	}
	subtitles, err := decodeLiveSubtitles(subtitlesValue, path+"/subtitles")
	if err != nil {
		return LiveTracks{}, err
	}
	trackIDs := make(map[string]bool, len(video)+len(audio)+len(subtitles))
	for index, item := range video {
		if err := registerTrackID(trackIDs, item.ID, path+"/video/"+strconv.Itoa(index)); err != nil {
			return LiveTracks{}, err
		}
	}
	for index, item := range audio {
		if err := registerTrackID(trackIDs, item.ID, path+"/audio/"+strconv.Itoa(index)); err != nil {
			return LiveTracks{}, err
		}
	}
	for index, item := range subtitles {
		if err := registerTrackID(trackIDs, item.ID, path+"/subtitles/"+strconv.Itoa(index)); err != nil {
			return LiveTracks{}, err
		}
	}
	return LiveTracks{Video: video, Audio: audio, Subtitles: subtitles}, nil
}

func decodeLiveVideos(value *cborValue, path string) ([]LiveVideo, error) {
	items, err := requireArray(value, path, 1, 16)
	if err != nil {
		return nil, err
	}
	videos := make([]LiveVideo, 0, len(items))
	resolutions := make(map[[2]int]bool, len(items))
	for index, item := range items {
		itemPath := path + "/" + strconv.Itoa(index)
		object, err := requireMap(item, itemPath)
		if err != nil {
			return nil, err
		}
		if err := checkMapKeys(object, map[string]bool{"id": true, "width": true, "height": true}, itemPath); err != nil {
			return nil, err
		}
		id, err := requiredIdentifier(object, "id", itemPath)
		if err != nil {
			return nil, err
		}
		width, err := requiredInteger(object, "width", itemPath, 1, 16384)
		if err != nil {
			return nil, err
		}
		height, err := requiredInteger(object, "height", itemPath, 1, 16384)
		if err != nil {
			return nil, err
		}
		resolution := [2]int{width, height}
		if resolutions[resolution] {
			return nil, newError(ErrorInvalidSchema, itemPath, "duplicate video resolution")
		}
		resolutions[resolution] = true
		videos = append(videos, LiveVideo{ID: id, Width: width, Height: height})
	}
	return videos, nil
}

func decodeLiveAudio(value *cborValue, path string) ([]LiveAudio, error) {
	items, err := requireArray(value, path, 0, 32)
	if err != nil {
		return nil, err
	}
	audio := make([]LiveAudio, 0, len(items))
	for index, item := range items {
		track, err := decodeLiveLanguageTrack(item, path+"/"+strconv.Itoa(index))
		if err != nil {
			return nil, err
		}
		audio = append(audio, LiveAudio(track))
	}
	return audio, nil
}

func decodeLiveSubtitles(value *cborValue, path string) ([]LiveSubtitle, error) {
	items, err := requireArray(value, path, 0, 32)
	if err != nil {
		return nil, err
	}
	subtitles := make([]LiveSubtitle, 0, len(items))
	for index, item := range items {
		track, err := decodeLiveLanguageTrack(item, path+"/"+strconv.Itoa(index))
		if err != nil {
			return nil, err
		}
		subtitles = append(subtitles, LiveSubtitle(track))
	}
	return subtitles, nil
}

type liveLanguageTrack struct {
	ID       string
	Language string
}

func decodeLiveLanguageTrack(value *cborValue, path string) (liveLanguageTrack, error) {
	object, err := requireMap(value, path)
	if err != nil {
		return liveLanguageTrack{}, err
	}
	if err := checkMapKeys(object, map[string]bool{"id": true, "language": true}, path); err != nil {
		return liveLanguageTrack{}, err
	}
	id, err := requiredIdentifier(object, "id", path)
	if err != nil {
		return liveLanguageTrack{}, err
	}
	language, err := requiredManifestLanguage(object, path)
	if err != nil {
		return liveLanguageTrack{}, err
	}
	return liveLanguageTrack{ID: id, Language: language}, nil
}

func requiredIdentifier(object map[string]*cborValue, key, path string) (string, error) {
	id, err := requiredText(object, key, path)
	if err != nil {
		return "", err
	}
	if !identifierPattern.MatchString(id) {
		return "", newError(ErrorInvalidSchema, pointerChild(path, key), "invalid identifier")
	}
	return id, nil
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

func registerTrackID(ids map[string]bool, id, itemPath string) error {
	if ids[id] {
		return newError(ErrorInvalidSchema, itemPath+"/id", "duplicate track ID")
	}
	ids[id] = true
	return nil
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
	root := cborMapValue(map[string]*cborValue{
		"schema": cborTextValue(manifest.Schema), "version": cborModelInteger(manifest.Version),
		"kind": cborTextValue(manifest.Kind), "title": cborTextValue(manifest.Title),
		"description": cborTextValue(manifest.Description), "cover": cborMapValue(map[string]*cborValue{
			"mediaType": cborTextValue(manifest.Cover.MediaType), "data": cborBytesValue(manifest.Cover.Data),
		}),
	})
	if manifest.Parts != nil {
		parts := make([]*cborValue, 0, len(manifest.Parts))
		for _, part := range manifest.Parts {
			item := cborMapValue(map[string]*cborValue{"id": cborTextValue(part.ID)})
			if part.Video != nil {
				video := make([]*cborValue, 0, len(part.Video))
				for _, entry := range part.Video {
					video = append(video, cborMapValue(map[string]*cborValue{
						"id": cborTextValue(entry.ID), "width": cborModelInteger(entry.Width),
						"height": cborModelInteger(entry.Height), "mediaType": cborTextValue(entry.MediaType),
						"seedHash": cborTextValue(entry.SeedHash),
					}))
				}
				item.object.index["video"] = len(item.object.entries)
				item.object.entries = append(item.object.entries, cborMapEntry{key: "video", keyBytes: canonicalCBOR(cborTextValue("video")), value: &cborValue{kind: cborArray, array: video}})
			}
			if part.Audio != nil {
				audio := make([]*cborValue, 0, len(part.Audio))
				for _, entry := range part.Audio {
					audio = append(audio, cborMapValue(map[string]*cborValue{
						"id": cborTextValue(entry.ID), "language": cborTextValue(entry.Language),
						"mediaType": cborTextValue(entry.MediaType), "seedHash": cborTextValue(entry.SeedHash),
					}))
				}
				item.object.index["audio"] = len(item.object.entries)
				item.object.entries = append(item.object.entries, cborMapEntry{key: "audio", keyBytes: canonicalCBOR(cborTextValue("audio")), value: &cborValue{kind: cborArray, array: audio}})
			}
			if part.Subtitles != nil {
				subtitles := make([]*cborValue, 0, len(part.Subtitles))
				for _, entry := range part.Subtitles {
					subtitles = append(subtitles, cborMapValue(map[string]*cborValue{
						"id": cborTextValue(entry.ID), "language": cborTextValue(entry.Language),
						"mediaType": cborTextValue(entry.MediaType), "seedHash": cborTextValue(entry.SeedHash),
					}))
				}
				item.object.index["subtitles"] = len(item.object.entries)
				item.object.entries = append(item.object.entries, cborMapEntry{key: "subtitles", keyBytes: canonicalCBOR(cborTextValue("subtitles")), value: &cborValue{kind: cborArray, array: subtitles}})
			}
			parts = append(parts, item)
		}
		root.object.index["parts"] = len(root.object.entries)
		root.object.entries = append(root.object.entries, cborMapEntry{key: "parts", keyBytes: canonicalCBOR(cborTextValue("parts")), value: &cborValue{kind: cborArray, array: parts}})
	}
	if manifest.Source != nil {
		root.object.index["source"] = len(root.object.entries)
		root.object.entries = append(root.object.entries, cborMapEntry{key: "source", keyBytes: canonicalCBOR(cborTextValue("source")), value: cborMapValue(map[string]*cborValue{
			"transport": cborTextValue(manifest.Source.Transport), "sessionId": cborTextValue(manifest.Source.SessionID),
		})})
	}
	if manifest.Tracks != nil {
		tracks := cborMapValue(map[string]*cborValue{})
		if manifest.Tracks.Video != nil {
			video := make([]*cborValue, 0, len(manifest.Tracks.Video))
			for _, entry := range manifest.Tracks.Video {
				video = append(video, cborMapValue(map[string]*cborValue{
					"id": cborTextValue(entry.ID), "width": cborModelInteger(entry.Width), "height": cborModelInteger(entry.Height),
				}))
			}
			tracks.object.index["video"] = len(tracks.object.entries)
			tracks.object.entries = append(tracks.object.entries, cborMapEntry{key: "video", keyBytes: canonicalCBOR(cborTextValue("video")), value: &cborValue{kind: cborArray, array: video}})
		}
		if manifest.Tracks.Audio != nil {
			audio := make([]*cborValue, 0, len(manifest.Tracks.Audio))
			for _, entry := range manifest.Tracks.Audio {
				audio = append(audio, cborMapValue(map[string]*cborValue{
					"id": cborTextValue(entry.ID), "language": cborTextValue(entry.Language),
				}))
			}
			tracks.object.index["audio"] = len(tracks.object.entries)
			tracks.object.entries = append(tracks.object.entries, cborMapEntry{key: "audio", keyBytes: canonicalCBOR(cborTextValue("audio")), value: &cborValue{kind: cborArray, array: audio}})
		}
		if manifest.Tracks.Subtitles != nil {
			subtitles := make([]*cborValue, 0, len(manifest.Tracks.Subtitles))
			for _, entry := range manifest.Tracks.Subtitles {
				subtitles = append(subtitles, cborMapValue(map[string]*cborValue{
					"id": cborTextValue(entry.ID), "language": cborTextValue(entry.Language),
				}))
			}
			tracks.object.index["subtitles"] = len(tracks.object.entries)
			tracks.object.entries = append(tracks.object.entries, cborMapEntry{key: "subtitles", keyBytes: canonicalCBOR(cborTextValue("subtitles")), value: &cborValue{kind: cborArray, array: subtitles}})
		}
		root.object.index["tracks"] = len(root.object.entries)
		root.object.entries = append(root.object.entries, cborMapEntry{key: "tracks", keyBytes: canonicalCBOR(cborTextValue("tracks")), value: tracks})
	}
	return root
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
