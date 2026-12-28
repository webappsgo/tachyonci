package graphql

import (
	"context"
	"errors"
)

type publicHealthLookupContextKey struct{}

type PublicHealthLookup func(context.Context) (*HealthStatus, error)

func WithPublicHealthLookup(ctx context.Context, lookup PublicHealthLookup) context.Context {
	return context.WithValue(ctx, publicHealthLookupContextKey{}, lookup)
}

func LookupPublicHealth(ctx context.Context) (*HealthStatus, error) {
	lookup, ok := ctx.Value(publicHealthLookupContextKey{}).(PublicHealthLookup)
	if !ok || lookup == nil {
		return nil, errors.New("public health lookup is unavailable")
	}
	return lookup(ctx)
}
