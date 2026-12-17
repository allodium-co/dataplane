package main

import (
	"reflect"
	"slices"
	"testing"

	"github.com/allodium-co/dataplane/internal/installwait"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func TestRoute(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		args []string
		run  command
		rest []string
	}{
		{"apply", []string{"apply", "--once"}, releaseapplier.RunCLI, []string{"--once"}},
		{"await-install", []string{"await-install", "--settle", "1m"}, installwait.RunCLI, []string{"--settle", "1m"}},
		{"run", []string{"run", "--once"}, releaseverifier.RunCLI, []string{"run", "--once"}},
		{"apply as an argument", []string{"diff", "apply"}, releaseverifier.RunCLI, []string{"diff", "apply"}},
		{"nothing", nil, releaseverifier.RunCLI, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			run, rest := route(tc.args)
			if reflect.ValueOf(run).Pointer() != reflect.ValueOf(tc.run).Pointer() || !slices.Equal(rest, tc.rest) {
				t.Errorf("route(%v) chose the wrong command or arguments %v", tc.args, rest)
			}
		})
	}
}
