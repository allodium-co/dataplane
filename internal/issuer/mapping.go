package issuer

import (
	"context"
	"errors"

	"github.com/allodium-co/contract/tokenclaims"
)

var ErrUnmappedServiceAccount = errors.New("issuer: service account is not mapped")

type IdentityInput struct {
	Subject string
	Groups  []string
}

type MappedClaims struct {
	Groups []string
	Roles  []tokenclaims.Role
}

type MappingStore interface {
	MapUser(ctx context.Context, input IdentityInput) (MappedClaims, error)
	MapServiceAccount(ctx context.Context, clientID string) (MappedClaims, error)
}

type DenyAllMappingStore struct{}

var _ MappingStore = DenyAllMappingStore{}

func (DenyAllMappingStore) MapUser(context.Context, IdentityInput) (MappedClaims, error) {
	return MappedClaims{}, nil
}

func (DenyAllMappingStore) MapServiceAccount(context.Context, string) (MappedClaims, error) {
	return MappedClaims{}, ErrUnmappedServiceAccount
}
