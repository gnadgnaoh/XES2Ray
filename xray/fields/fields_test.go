// Prints every JSON option of an outbound that this Xray version knows. It is
// compiled into Xray's own package through "go test -overlay" (see ../fields.sh),
// so the source tree stays untouched.
package conf

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestFields(t *testing.T) {
	masks := func(loader *JSONConfigLoader) map[string]any {
		all := map[string]any{}
		for name, create := range loader.cache {
			all[name] = describe(reflect.TypeOf(create()), nil)
		}
		return all
	}
	fields := describe(reflect.TypeOf(OutboundDetourConfig{}), nil).(map[string]any)
	fields["settings"] = describe(reflect.TypeOf(VLessOutboundConfig{}), nil)
	mask := fields["streamSettings"].(map[string]any)["finalmask"].(map[string]any)
	mask["tcp"] = masks(tcpmaskLoader)
	mask["udp"] = masks(udpmaskLoader)

	out, err := json.MarshalIndent(fields, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("FIELDS_OUT"), append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// describe turns a struct into a map of its options and everything else into the
// name of its type. Types that contain themselves end in "...".
func describe(t reflect.Type, seen []reflect.Type) any {
	for t.Kind() == reflect.Pointer || (t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Pointer) {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || t.PkgPath() != reflect.TypeOf(StreamConfig{}).PkgPath() {
		return t.String()
	}
	for _, s := range seen {
		if s == t {
			return "..."
		}
	}
	seen = append(seen, t)
	fields := map[string]any{}
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			fields[name] = describe(t.Field(i).Type, seen)
		}
	}
	if len(fields) == 0 {
		return t.String()
	}
	return fields
}
