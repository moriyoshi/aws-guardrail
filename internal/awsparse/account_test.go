package awsparse

import (
	"context"
	"testing"
)

func TestStaticAccountResolver(t *testing.T) {
	r := &StaticAccountResolver{AccountID: "123456789012"}
	id, err := r.ResolveAccountID(context.Background(), "AKIAIOSFODNN7EXAMPLE")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if id != "123456789012" {
		t.Errorf("got %q, want %q", id, "123456789012")
	}
}

func TestStaticAccountResolverIgnoresAccessKey(t *testing.T) {
	r := &StaticAccountResolver{AccountID: "111111111111"}
	id1, _ := r.ResolveAccountID(context.Background(), "KEY1")
	id2, _ := r.ResolveAccountID(context.Background(), "KEY2")
	if id1 != id2 {
		t.Errorf("expected same account for different keys, got %q and %q", id1, id2)
	}
}
