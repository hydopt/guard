package guard

import "context"

// RoleStore resolves the roles for an email address. It is consulted when a
// guard session token is minted, so the resulting roles ride along as token
// claims. It is also used at request time by the EnrichFromStore middleware,
// which appends the store's roles to the ones the token already carries — so
// an application can run guard without a role system and layer its own stores
// on top, one or many, via chaining.
type RoleStore interface {
	RolesByEmail(ctx context.Context, email string) ([]string, error)
	Register(ctx context.Context, user User) error
}

// InMemoryRoleStore is a RoleStore backed by a static slice of users.
type InMemoryRoleStore []User

func (s InMemoryRoleStore) RolesByEmail(_ context.Context, email string) ([]string, error) {
	for _, u := range s {
		if u.Email == email {
			return u.Roles, nil
		}
	}
	return nil, nil
}

func (s *InMemoryRoleStore) Register(_ context.Context, user User) error {
	*s = append(*s, user)
	return nil
}
