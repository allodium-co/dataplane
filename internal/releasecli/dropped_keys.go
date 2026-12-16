package releasecli

import (
	"fmt"
	"strings"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func droppedKeyWarnings(prev, next *metadata.RootType) ([]string, error) {
	var warnings []string
	for _, role := range []string{metadata.TIMESTAMP, metadata.SNAPSHOT} {
		dropped, err := keysDroppedBesideKeptOnes(prev, next, role)
		if err != nil {
			return nil, err
		}
		if len(dropped) > 0 {
			warnings = append(warnings, droppedKeyWarning(next.Version, role, dropped))
		}
	}
	return warnings, nil
}

func keysDroppedBesideKeptOnes(prev, next *metadata.RootType, role string) ([]rootKey, error) {
	before, err := rootRoleKeys(prev, role)
	if err != nil {
		return nil, err
	}
	after, err := rootRoleKeys(next, role)
	if err != nil {
		return nil, err
	}
	dropped := keysMissingFrom(after, before)
	if len(dropped) == len(before) {
		return nil, nil
	}
	return dropped, nil
}

func droppedKeyWarning(version int64, role string, dropped []rootKey) string {
	ids := make([]string, 0, len(dropped))
	for _, key := range dropped {
		ids = append(ids, key.id)
	}
	return fmt.Sprintf("root version %[1]d drops %[2]s key %[3]s and keeps another %[2]s key. "+
		"Installs stop comparing the %[2]s versions they accepted while trusting %[3]s, "+
		"so older %[2]s metadata signed with a kept key is accepted again until it expires. "+
		"If %[3]s may have leaked, do not publish this root: delete %[1]d.root.json and rotate again "+
		"from the root before it, replacing every %[2]s key at once.", version, role, strings.Join(ids, " and "))
}
