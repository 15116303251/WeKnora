package businessrbac

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestClaimInt64FromAny(t *testing.T) {
	cases := []struct {
		in   interface{}
		want int64
		ok   bool
	}{
		{float64(123), 123, true},
		{json.Number("456"), 456, true},
		{int64(7), 7, true},
		{int(8), 8, true},
		{uint64(9), 9, true},
		{"10", 10, true},
		{"not-a-number", 0, false},
		{nil, 0, false},
	}
	for _, tc := range cases {
		got, ok := claimInt64FromAny(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("claimInt64FromAny(%v) = (%d, %v), want (%d, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestIsBusinessJWT(t *testing.T) {
	business := map[string]interface{}{"userId": float64(1), "tenantId": float64(2), "tokenVersion": float64(0)}
	if !IsBusinessJWT("raw", business) {
		t.Fatal("expected business JWT")
	}
	native := map[string]interface{}{"user_id": "uuid-1", "tenant_id": float64(1)}
	if IsBusinessJWT("raw", native) {
		t.Fatal("native JWT must not be treated as business JWT")
	}
	if IsBusinessJWT("", business) || IsBusinessJWT("raw", nil) {
		t.Fatal("empty token/claims must not be business JWT")
	}
}

func TestFlexInt64(t *testing.T) {
	var d AuthorizeDecision
	if err := json.Unmarshal([]byte(`{"decision":"ALLOW","cacheTtlMs":"0"}`), &d); err != nil {
		t.Fatalf("string cacheTtlMs: %v", err)
	}
	if d.CacheTTLMS != 0 {
		t.Fatalf("got %d", d.CacheTTLMS)
	}
	if err := json.Unmarshal([]byte(`{"decision":"ALLOW","cacheTtlMs":1500}`), &d); err != nil {
		t.Fatalf("numeric cacheTtlMs: %v", err)
	}
	if d.CacheTTLMS != 1500 {
		t.Fatalf("got %d", d.CacheTTLMS)
	}
}

func TestParseBusinessClaims(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-shared-secret")
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"userId":       1,
		"tenantId":     42,
		"username":     "admin",
		"roleCodes":    []interface{}{"SUPER_ADMIN"},
		"tokenVersion": 3,
		"sub":          "1",
	})
	derived := base64.StdEncoding.EncodeToString([]byte("test-shared-secret"))
	signed, err := token.SignedString([]byte(derived))
	if err != nil {
		t.Fatal(err)
	}
	claims, _, err := ParseBusinessClaims(signed)
	if err != nil {
		t.Fatalf("ParseBusinessClaims failed: %v", err)
	}
	if claims.UserID != 1 || claims.TenantID != 42 || claims.TokenVersion != 3 || claims.Username != "admin" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if len(claims.RoleCodes) != 1 || claims.RoleCodes[0] != "SUPER_ADMIN" {
		t.Fatalf("unexpected roleCodes: %v", claims.RoleCodes)
	}

	other := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"userId": 1, "tenantId": 42,
	})
	wrongSigned, _ := other.SignedString([]byte("wrong-secret"))
	if _, _, err := ParseBusinessClaims(wrongSigned); err == nil {
		t.Fatal("wrong secret must be rejected")
	}
}
