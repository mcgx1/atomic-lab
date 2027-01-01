package main

import "testing"

func TestDeliverySupportedKindIoTPlugins(t *testing.T) {
	for _, kind := range []string{"mvpower-jaws-http", "tbk-dvr-http", "gpon-diag-http"} {
		if !deliverySupportedKind(kind) {
			t.Fatalf("IoT HTTP executor kind %q must be delivery-capable", kind)
		}
	}
	if deliverySupportedKind("mvpower-jaws-blind") || deliverySupportedKind("tbk-dvr-blind") ||
		deliverySupportedKind("huawei-hg532-blind") || deliverySupportedKind("realtek-miniigd-blind") ||
		deliverySupportedKind("dlink-dsl2750b-blind") {
		t.Fatal("only the reviewed direct-output HTTP executor kinds may be whitelisted")
	}
}
