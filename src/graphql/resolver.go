package graphql

// THIS CODE WILL BE UPDATED WITH SCHEMA CHANGES. PREVIOUS IMPLEMENTATION FOR SCHEMA CHANGES WILL BE KEPT IN THE COMMENT SECTION. IMPLEMENTATION FOR UNCHANGED SCHEMA WILL BE KEPT.

import (
	"context"
)

type Resolver struct{}

// APIV1 is the resolver for the apiV1 field.
func (r *queryResolver) APIV1(ctx context.Context) (*Autodiscover, error) {
	return LookupPublicAutodiscover(ctx)
}

// APIAutodiscover is the resolver for the apiAutodiscover field.
func (r *queryResolver) APIAutodiscover(ctx context.Context) (*Autodiscover, error) {
	return LookupPublicAutodiscover(ctx)
}

// Health is the resolver for the health field.
func (r *queryResolver) Health(ctx context.Context) (*HealthStatus, error) {
	return LookupPublicHealth(ctx)
}

// User is the resolver for the user field.
func (r *queryResolver) User(ctx context.Context, username string) (*PublicUser, error) {
	return LookupPublicUser(ctx, username)
}

// Security is the resolver for the security field.
func (r *queryResolver) Security(ctx context.Context) (*PublicSecurityOverview, error) {
	return LookupPublicSecurityOverview(ctx)
}

// SecurityPolicy is the resolver for the securityPolicy field.
func (r *queryResolver) SecurityPolicy(ctx context.Context) (string, error) {
	return LookupPublicSecurityPolicy(ctx)
}

// SecurityThanks is the resolver for the securityThanks field.
func (r *queryResolver) SecurityThanks(ctx context.Context) ([]*SecurityThankYou, error) {
	return LookupPublicSecurityThanks(ctx)
}

// McpHelp is the resolver for the mcpHelp field.
func (r *queryResolver) McpHelp(ctx context.Context) (*PublicMCPHelp, error) {
	return LookupPublicMCPHelp(ctx)
}

// Query returns QueryResolver implementation.
func (r *Resolver) Query() QueryResolver { return &queryResolver{r} }

type queryResolver struct{ *Resolver }

// !!! WARNING !!!
// The code below was going to be deleted when updating resolvers. It has been copied here so you have
// one last chance to move it out of harms way if you want. There are two reasons this happens:
//  - When renaming or deleting a resolver the old code will be put in here. You can safely delete
//    it when you're done.
//  - You have helper methods in this file. Move them out to keep these resolver files clean.
/*
	type Resolver struct{}
*/
