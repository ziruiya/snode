package model

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type outboundTagSource struct {
	Tag    string
	Source string
}

func collectAdditionalOutboundTagSources(path string, rawOutbounds []map[string]any) ([]outboundTagSource, error) {
	sources := collectRawOutboundTagSources(rawOutbounds)
	customSources, err := collectCustomConfigOutboundTagSources(path)
	if err != nil {
		return nil, err
	}
	sources = append(sources, customSources...)
	return sources, nil
}

func collectRawOutboundTagSources(outbounds []map[string]any) []outboundTagSource {
	if len(outbounds) == 0 {
		return nil
	}
	sources := make([]outboundTagSource, 0, len(outbounds))
	for i, outbound := range outbounds {
		tag, _ := outbound["tag"].(string)
		tag = strings.TrimSpace(tag)
		if tag == "" {
			continue
		}
		sources = append(sources, outboundTagSource{Tag: tag, Source: fmt.Sprintf("kernel.custom_outbound[%d]", i)})
	}
	return sources
}

func collectCustomConfigOutboundTagSources(path string) ([]outboundTagSource, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read custom config %q: %w", path, err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, nil
	}

	decoded := make(map[string]any)
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal(data, &decoded); err != nil {
			return nil, fmt.Errorf("parse custom config as JSON: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(data, &decoded); err != nil {
			return nil, fmt.Errorf("parse custom config as YAML: %w", err)
		}
	}

	items, ok, err := toSliceOfMaps(decoded["outbounds"])
	if err != nil {
		return nil, fmt.Errorf("parse custom config outbounds: %w", err)
	}
	if !ok {
		return nil, nil
	}
	sources := make([]outboundTagSource, 0, len(items))
	for i, item := range items {
		tag, _ := item["tag"].(string)
		tag = strings.TrimSpace(tag)
		if tag == "" {
			continue
		}
		sources = append(sources, outboundTagSource{Tag: tag, Source: fmt.Sprintf("kernel.custom_config.outbounds[%d]", i)})
	}
	return sources, nil
}

// toSliceOfMaps converts a decoded list value to a slice of maps.
// F-N-22-12: a non-map entry is a malformed item, not an item to
// drop silently — dropping it would hide its tag from the collision
// and available-tag sets with no error anywhere, so it is reported.
func toSliceOfMaps(v any) ([]map[string]any, bool, error) {
	if v == nil {
		return nil, false, nil
	}
	switch items := v.(type) {
	case []any:
		result := make([]map[string]any, 0, len(items))
		for i, item := range items {
			mapped, ok := toMap(item)
			if !ok {
				return nil, false, fmt.Errorf("outbounds[%d] must be an object, got %T", i, item)
			}
			result = append(result, mapped)
		}
		return result, len(result) > 0, nil
	case []map[string]any:
		return items, len(items) > 0, nil
	default:
		return nil, false, nil
	}
}

func toMap(v any) (map[string]any, bool) {
	switch mapped := v.(type) {
	case map[string]any:
		return mapped, true
	case map[any]any:
		result := make(map[string]any, len(mapped))
		for k, val := range mapped {
			result[fmt.Sprint(k)] = val
		}
		return result, true
	default:
		return nil, false
	}
}

func validateOutboundTagCollisions(structured []OutboundConfig, additional []outboundTagSource) error {
	seen := make(map[string]string, len(additional))
	for _, source := range additional {
		key := strings.ToLower(strings.TrimSpace(source.Tag))
		if key == "" {
			continue
		}
		if prev, exists := seen[key]; exists {
			return fmt.Errorf("%s.tag duplicates %q from %s", source.Source, source.Tag, prev)
		}
		seen[key] = source.Source
	}
	for i, outbound := range structured {
		key := strings.ToLower(strings.TrimSpace(outbound.Tag))
		if key == "" {
			continue
		}
		if prev, exists := seen[key]; exists {
			return fmt.Errorf("custom_outbounds[%d].tag duplicates %q from %s", i, outbound.Tag, prev)
		}
		// F-N-22-11: record structured tags too — without this the
		// second loop only ever checked against additional sources
		// and earlier structured entries were never compared with
		// each other by this function.
		seen[key] = fmt.Sprintf("custom_outbounds[%d]", i)
	}
	return nil
}

func additionalTagNames(sources []outboundTagSource) []string {
	if len(sources) == 0 {
		return nil
	}
	tags := make([]string, 0, len(sources))
	for _, source := range sources {
		tags = append(tags, source.Tag)
	}
	return tags
}
