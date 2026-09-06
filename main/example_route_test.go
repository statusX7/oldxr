package main

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/infra/conf"
)

func TestShippedRouteHasEffectiveConditions(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("XRAY_LOCATION_ASSET", dir)
	data, err := os.ReadFile("route.json")
	if err != nil {
		t.Fatal(err)
	}
	var input conf.RouterConfig
	if err := json.Unmarshal(data, &input); err != nil {
		t.Fatal(err)
	}
	config, err := input.Build()
	if err != nil {
		t.Fatal(err)
	}
	if len(config.Rule) == 0 {
		t.Fatal("shipped route must contain effective rules")
	}
	for i, rule := range config.Rule {
		if _, err := rule.BuildCondition(); err != nil {
			t.Fatalf("shipped rule %d cannot initialize: %v", i, err)
		}
	}
	// Configuration errors remain explicit; the sample fix must not silently
	// discard an invalid user-supplied rule or turn it into a catch-all.
	if _, err := (&router.RoutingRule{}).BuildCondition(); err == nil {
		t.Fatal("empty user rule unexpectedly accepted")
	}
}
