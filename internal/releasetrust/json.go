package releasetrust

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"

	"github.com/allodium-co/contract/release"
)

var rawMessageType = reflect.TypeFor[json.RawMessage]()

func decodeStrict(raw []byte, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("%w: expected JSON object", release.ErrInvalidJSON)
	}
	targetType := derefType(reflect.TypeOf(dst))
	if err := scanJSON(trimmed, targetType); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if strings.Contains(err.Error(), "json: unknown field ") {
			return fmt.Errorf("%w: %w", release.ErrUnknownField, err)
		}
		return fmt.Errorf("%w: %w", release.ErrInvalidJSON, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("%w: trailing data after JSON object", release.ErrInvalidJSON)
	}
	return nil
}

func scanJSON(trimmed []byte, rootType reflect.Type) error {
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := scanValue(dec, rootType); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("%w: trailing data after JSON object", release.ErrInvalidJSON)
		}
		return fmt.Errorf("%w: %w", release.ErrInvalidJSON, err)
	}
	return nil
}

func scanValue(dec *json.Decoder, typ reflect.Type) error {
	typ = derefType(typ)
	if typ == rawMessageType {
		typ = nil
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %w", release.ErrInvalidJSON, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		return scanObject(dec, typ)
	case '[':
		return scanArray(dec, sliceElemType(typ))
	default:
		return fmt.Errorf("%w: unexpected delimiter %q", release.ErrInvalidJSON, delim)
	}
}

func scanArray(dec *json.Decoder, elemType reflect.Type) error {
	for dec.More() {
		if err := scanValue(dec, elemType); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("%w: %w", release.ErrInvalidJSON, err)
	}
	return nil
}

func scanObject(dec *json.Decoder, typ reflect.Type) error {
	fields, mapElem := objectFieldTypes(typ)
	seen := make(map[string]struct{})
	for dec.More() {
		key, err := nextObjectKey(dec, seen)
		if err != nil {
			return err
		}
		valType, err := resolveFieldType(key, fields, mapElem)
		if err != nil {
			return err
		}
		if err := scanValue(dec, valType); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("%w: %w", release.ErrInvalidJSON, err)
	}
	return nil
}

func nextObjectKey(dec *json.Decoder, seen map[string]struct{}) (string, error) {
	kTok, err := dec.Token()
	if err != nil {
		return "", fmt.Errorf("%w: %w", release.ErrInvalidJSON, err)
	}
	key, ok := kTok.(string)
	if !ok {
		return "", fmt.Errorf("%w: object key must be a string", release.ErrInvalidJSON)
	}
	if _, dup := seen[key]; dup {
		return "", fmt.Errorf("%w: %w: %q", release.ErrInvalidJSON, release.ErrDuplicateKey, key)
	}
	seen[key] = struct{}{}
	return key, nil
}

func resolveFieldType(key string, fields map[string]reflect.Type, mapElem reflect.Type) (reflect.Type, error) {
	if fields == nil {
		return mapElem, nil
	}
	if ft, exact := fields[key]; exact {
		return ft, nil
	}
	for canonical := range fields {
		if strings.EqualFold(key, canonical) {
			return nil, fmt.Errorf("%w: key %q does not match canonical %q", release.ErrUnknownField, key, canonical)
		}
	}
	return nil, fmt.Errorf("%w: unknown field %q", release.ErrUnknownField, key)
}

func objectFieldTypes(typ reflect.Type) (map[string]reflect.Type, reflect.Type) {
	if typ == nil {
		return nil, nil
	}
	if typ.Kind() == reflect.Struct {
		return structJSONFields(typ), nil
	}
	if typ.Kind() == reflect.Map {
		return nil, typ.Elem()
	}
	return nil, nil
}

func sliceElemType(typ reflect.Type) reflect.Type {
	if typ != nil && (typ.Kind() == reflect.Slice || typ.Kind() == reflect.Array) {
		return typ.Elem()
	}
	return nil
}

func derefType(typ reflect.Type) reflect.Type {
	for typ != nil && typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	return typ
}

func structJSONFields(typ reflect.Type) map[string]reflect.Type {
	out := make(map[string]reflect.Type, typ.NumField())
	for i := range typ.NumField() {
		f := typ.Field(i)
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		out[name] = f.Type
	}
	return out
}
