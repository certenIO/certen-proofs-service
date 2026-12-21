// Package strictjson reads a JSON document that must say exactly what it seems to say. encoding/json matches a member to a field
// without regard to case, takes the last of two members of one name, and stops at the end of the first value: a document could show
// one value and be read as another. Here a member is taken only by its exact name, once, and nothing may follow the value.
package strictjson

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"
)

var (
	jsonUnmarshaler = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()
	textUnmarshaler = reflect.TypeOf((*encoding.TextUnmarshaler)(nil)).Elem()
	rawMessage      = reflect.TypeOf(json.RawMessage(nil))
)

// Unmarshal reads raw into v, a pointer.
func Unmarshal(raw []byte, v interface{}) error {
	t := reflect.TypeOf(v)
	if t == nil || t.Kind() != reflect.Pointer {
		return errors.New("strictjson: the target is not a pointer")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := walk(d, t.Elem(), "the document"); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("something follows the document")
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

// Decode reads all of r into v, a pointer.
func Decode(r io.Reader, v interface{}) error {
	raw, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	return Unmarshal(raw, v)
}

// walk goes over one value and refuses, in every object, a member given twice and, where a struct takes the object, a member that
// is not the exact name of one of its fields. t is nil where the type says nothing about the names inside.
func walk(d *json.Decoder, t reflect.Type, where string) error {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t != nil && (t == rawMessage || reflect.PointerTo(t).Implements(jsonUnmarshaler) || reflect.PointerTo(t).Implements(textUnmarshaler)) {
		t = nil
	}
	tok, err := d.Token()
	if err != nil {
		return notJSON(err)
	}
	switch tok {
	case json.Delim('['):
		var elem reflect.Type
		if t != nil && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) {
			elem = t.Elem()
		}
		for i := 0; d.More(); i++ {
			if err := walk(d, elem, fmt.Sprintf("%s[%d]", where, i)); err != nil {
				return err
			}
		}
	case json.Delim('{'):
		var fields map[string]reflect.Type
		var key, elem reflect.Type
		if t != nil && t.Kind() == reflect.Struct {
			fields = fieldsOf(t)
		} else if t != nil && t.Kind() == reflect.Map {
			key, elem = t.Key(), t.Elem()
		}
		seen := map[string]bool{}
		for d.More() {
			k, err := d.Token()
			if err != nil {
				return notJSON(err)
			}
			name := k.(string) // the decoder gives nothing else in this place
			same := keyValue(key, name)
			if seen[same] {
				return fmt.Errorf("%s has %q twice", where, name)
			}
			seen[same] = true
			next := elem
			if fields != nil {
				ft, ok := fields[name]
				if !ok {
					return fmt.Errorf("%s has %q, which is not the exact name of a member (unknown field)", where, name)
				}
				next = ft
			}
			if err := walk(d, next, where+"."+name); err != nil {
				return err
			}
		}
	default:
		return nil // a scalar
	}
	if _, err := d.Token(); err != nil { // the closing bracket
		return notJSON(err)
	}
	return nil
}

// keyValue is what a map of this key type takes a name for, in words: "1" and "01" are one number, and an address in two cases is
// one address. Where the type cannot read the name, the name itself: the decoder will refuse it.
func keyValue(t reflect.Type, name string) string {
	if t == nil {
		return name
	}
	v := reflect.New(t)
	if u, ok := v.Interface().(encoding.TextUnmarshaler); ok {
		if u.UnmarshalText([]byte(name)) == nil {
			return fmt.Sprintf("%#v", v.Elem().Interface())
		}
		return name
	}
	switch t.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if n, err := strconv.ParseInt(name, 10, 64); err == nil {
			return strconv.FormatInt(n, 10)
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if n, err := strconv.ParseUint(name, 10, 64); err == nil {
			return strconv.FormatUint(n, 10)
		}
	}
	return name
}

func notJSON(err error) error {
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return err
}

// fieldsOf is the exact names a struct takes, those of embedded structs among them.
func fieldsOf(t reflect.Type) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" {
			e := f.Type
			if e.Kind() == reflect.Pointer {
				e = e.Elem()
			}
			if e.Kind() == reflect.Struct {
				for n, ft := range fieldsOf(e) {
					if _, ok := out[n]; !ok {
						out[n] = ft
					}
				}
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		out[name] = f.Type
	}
	return out
}
