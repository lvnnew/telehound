package rbac

import "testing"

func TestEvalLabelsExpression(t *testing.T) {
	labels := map[string]string{"env": "lab", "tier": "auth"}
	ok, err := EvalLabelsExpression(`labels["env"] == "lab" && labels["tier"] == "auth"`, labels)
	if err != nil || !ok {
		t.Fatalf("got ok=%v err=%v", ok, err)
	}
	ok, err = EvalLabelsExpression(`labels.env == "prod"`, labels)
	if err != nil || ok {
		t.Fatalf("expected false, got ok=%v err=%v", ok, err)
	}
	_, err = EvalLabelsExpression(`labels["env"] ???`, labels)
	if err == nil {
		t.Fatal("expected parse error")
	}
}
