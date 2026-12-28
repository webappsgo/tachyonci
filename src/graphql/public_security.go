package graphql

import "context"

type publicSecurityOverviewLookupContextKey struct{}
type publicSecurityPolicyLookupContextKey struct{}
type publicSecurityThanksLookupContextKey struct{}

type PublicSecurityOverviewLookup func(context.Context) (*PublicSecurityOverview, error)
type PublicSecurityPolicyLookup func(context.Context) (string, error)
type PublicSecurityThanksLookup func(context.Context) ([]*SecurityThankYou, error)

func WithPublicSecurityOverviewLookup(ctx context.Context, lookup PublicSecurityOverviewLookup) context.Context {
	return context.WithValue(ctx, publicSecurityOverviewLookupContextKey{}, lookup)
}

func WithPublicSecurityPolicyLookup(ctx context.Context, lookup PublicSecurityPolicyLookup) context.Context {
	return context.WithValue(ctx, publicSecurityPolicyLookupContextKey{}, lookup)
}

func WithPublicSecurityThanksLookup(ctx context.Context, lookup PublicSecurityThanksLookup) context.Context {
	return context.WithValue(ctx, publicSecurityThanksLookupContextKey{}, lookup)
}

func LookupPublicSecurityOverview(ctx context.Context) (*PublicSecurityOverview, error) {
	lookup, ok := ctx.Value(publicSecurityOverviewLookupContextKey{}).(PublicSecurityOverviewLookup)
	if !ok || lookup == nil {
		return &PublicSecurityOverview{Contacts: []*SecurityContact{}, PGP: &PublicPGPKey{Available: false}}, nil
	}
	return lookup(ctx)
}

func LookupPublicSecurityPolicy(ctx context.Context) (string, error) {
	lookup, ok := ctx.Value(publicSecurityPolicyLookupContextKey{}).(PublicSecurityPolicyLookup)
	if !ok || lookup == nil {
		return "", nil
	}
	return lookup(ctx)
}

func LookupPublicSecurityThanks(ctx context.Context) ([]*SecurityThankYou, error) {
	lookup, ok := ctx.Value(publicSecurityThanksLookupContextKey{}).(PublicSecurityThanksLookup)
	if !ok || lookup == nil {
		return []*SecurityThankYou{}, nil
	}
	return lookup(ctx)
}
