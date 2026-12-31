package rbac

import "testing"

func TestEvalLabelsExpressionBasics(t *testing.T) {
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

func TestEvalLabelsExpressionFunctionsLiveParity(t *testing.T) {
	labels := map[string]string{"env": "lab", "team": "platform", "role": "auth"}
	traits := map[string][]string{"team": {"auth", "platform"}, "email": {"alice@example.com"}}
	env := ExprEnv{Labels: labels, Traits: traits, UserName: "alice"}

	mustTrue := func(expr string) {
		t.Helper()
		ok, err := EvalLabelsExpressionEnv(expr, env)
		if err != nil || !ok {
			t.Fatalf("%s: ok=%v err=%v", expr, ok, err)
		}
	}
	mustFalse := func(expr string) {
		t.Helper()
		ok, err := EvalLabelsExpressionEnv(expr, env)
		if err != nil || ok {
			t.Fatalf("%s: want false, ok=%v err=%v", expr, ok, err)
		}
	}
	mustErr := func(expr string) {
		t.Helper()
		_, err := EvalLabelsExpressionEnv(expr, env)
		if err == nil {
			t.Fatalf("%s: expected error (Teleport-rejected)", expr)
		}
	}

	// Verified live on Teleport CE 18.4.0 via tsh ls
	mustTrue(`contains(labels["env"], "lab")`)
	mustTrue(`regexp.match(labels["env"], "^lab$")`)
	mustTrue(`contains(user.spec.traits["team"], labels["role"])`)
	mustTrue(`contains_any(user.spec.traits["team"], strings.lower(labels_matching("role")))`)
	mustTrue(`contains(labels_matching("env"), "lab")`)
	mustTrue(`contains(email.local(user.spec.traits["email"]), "alice")`)
	mustTrue(`contains(regexp.replace(labels["env"], "^l", "L"), "Lab")`)
	mustTrue(`labels["env"] == "lab" && labels["tier"] != "web"`) // tier missing → ""
	mustFalse(`contains(labels["env"], "prod")`)
	mustFalse(`regexp.match(labels["env"], "^prod$")`)

	// Teleport CE 18.4.0 rejects these — must stay unevaluable (never grant)
	mustErr(`equals(labels["env"], "lab")`)
	mustErr(`hasPrefix(labels["env"], "la")`)
	mustErr(`is_subset(user.spec.traits["team"], labels["team"])`)
	mustErr(`set("lab", "staging")`)
	mustErr(`exists(labels["env"])`)
	mustErr(`split(labels["env"], "-")`)
	mustErr(`user.metadata.name == "alice"`)
	mustErr(`user.spec.traits["team"][0] == "auth"`)
	mustErr(`user.spec.traits["team"] == "auth"`) // == not supported for []string
}

func TestMatchLabelMatchersAND(t *testing.T) {
	sel := map[string][]string{"region": {"eu"}}
	labels := map[string]string{"region": "eu", "env": "lab"}
	ok, _, err := MatchLabelMatchers(sel, `contains(labels["env"], "lab")`, ExprEnv{Labels: labels})
	if err != nil || !ok {
		t.Fatalf("combo AND should match: ok=%v err=%v", ok, err)
	}
	ok, _, err = MatchLabelMatchers(sel, `contains(labels["env"], "prod")`, ExprEnv{Labels: labels})
	if err != nil || ok {
		t.Fatalf("combo AND should fail on expr: ok=%v err=%v", ok, err)
	}
}
