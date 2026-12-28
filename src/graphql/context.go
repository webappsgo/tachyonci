package graphql

import (
	"context"
	"net/http"
)

type requestContextKey struct{}
type publicUserLookupContextKey struct{}
type publicAutodiscoverLookupContextKey struct{}
type publicMCPHelpLookupContextKey struct{}

type PublicUserLookup func(context.Context, string) (*PublicUser, error)
type PublicAutodiscoverLookup func(context.Context) (*Autodiscover, error)
type PublicMCPHelpLookup func(context.Context) (*PublicMCPHelp, error)

func WithHTTPRequest(ctx context.Context, request *http.Request) context.Context {
	return context.WithValue(ctx, requestContextKey{}, request)
}

func HTTPRequest(ctx context.Context) (*http.Request, bool) {
	request, ok := ctx.Value(requestContextKey{}).(*http.Request)
	return request, ok
}

func WithPublicUserLookup(ctx context.Context, lookup PublicUserLookup) context.Context {
	return context.WithValue(ctx, publicUserLookupContextKey{}, lookup)
}

func LookupPublicUser(ctx context.Context, username string) (*PublicUser, error) {
	lookup, ok := ctx.Value(publicUserLookupContextKey{}).(PublicUserLookup)
	if !ok || lookup == nil {
		return nil, nil
	}
	return lookup(ctx, username)
}

func WithPublicAutodiscoverLookup(ctx context.Context, lookup PublicAutodiscoverLookup) context.Context {
	return context.WithValue(ctx, publicAutodiscoverLookupContextKey{}, lookup)
}

func LookupPublicAutodiscover(ctx context.Context) (*Autodiscover, error) {
	lookup, ok := ctx.Value(publicAutodiscoverLookupContextKey{}).(PublicAutodiscoverLookup)
	if !ok || lookup == nil {
		return nil, nil
	}
	return lookup(ctx)
}

func WithPublicMCPHelpLookup(ctx context.Context, lookup PublicMCPHelpLookup) context.Context {
	return context.WithValue(ctx, publicMCPHelpLookupContextKey{}, lookup)
}

func LookupPublicMCPHelp(ctx context.Context) (*PublicMCPHelp, error) {
	lookup, ok := ctx.Value(publicMCPHelpLookupContextKey{}).(PublicMCPHelpLookup)
	if !ok || lookup == nil {
		return &PublicMCPHelp{Aliases: []string{}, Tools: []*PublicMCPTool{}}, nil
	}
	return lookup(ctx)
}
