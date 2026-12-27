package propagation

import "testing"

func TestScopeCheckCIDRPolicy(t *testing.T) {
	scope, err := NewScope([]string{"10.0.0.0/24"}, []string{"10.0.0.10"})
	if err != nil {
		t.Fatal(err)
	}
	if err := scope.CheckCIDR("10.0.0.0/25"); err != nil {
		t.Fatalf("allowed /25: %v", err)
	}
	if err := scope.CheckCIDR("10.0.0.32/27"); err != nil {
		t.Fatalf("allowed /27: %v", err)
	}
	if err := scope.CheckCIDR("10.0.0.0/16"); err == nil {
		t.Fatal("supernet must be rejected")
	}
	if err := scope.CheckCIDR("10.0.0.0/24"); err != nil {
		t.Fatalf("CIDR containing protected IP should be allowed but skip protected during expansion: %v", err)
	}
	if err := scope.Check(Target{Address: "10.0.0.10", Port: 80, Protocol: "tcp"}); err == nil {
		t.Fatal("protected target must be rejected")
	}
	if err := scope.CheckCIDR("not-a-cidr"); err == nil {
		t.Fatal("invalid CIDR must be rejected")
	}
}
