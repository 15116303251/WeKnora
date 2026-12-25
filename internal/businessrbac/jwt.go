package businessrbac

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Tencent/WeKnora/internal/application/service"
	"github.com/golang-jwt/jwt/v5"
)

var (
	ErrInvalidBusinessJWT = errors.New("invalid business JWT")
)

// ParseBusinessClaims verifies the business JWT signature using the single
// shared JWT_SECRET and extracts the claims defined in design 3.2.
//
// sub is deliberately NOT used as an identity source.
func ParseBusinessClaims(raw string) (*Claims, jwt.MapClaims, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil, ErrInvalidBusinessJWT
	}
	secret := service.GetBusinessJwtSecret()
	if secret == "" {
		return nil, nil, ErrInvalidBusinessJWT
	}
	token, err := jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return []byte(secret), nil
	})
	if err != nil || token == nil || !token.Valid {
		return nil, nil, ErrInvalidBusinessJWT
	}
	mc, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, nil, ErrInvalidBusinessJWT
	}
	if !IsBusinessJWT(raw, mc) {
		return nil, nil, ErrInvalidBusinessJWT
	}
	userID, ok := claimInt64(mc, "userId")
	if !ok || userID <= 0 {
		return nil, nil, ErrInvalidBusinessJWT
	}
	tenantID, ok := claimInt64(mc, "tenantId")
	if !ok || tenantID <= 0 {
		return nil, nil, ErrInvalidBusinessJWT
	}
	claims := &Claims{
		UserID:       userID,
		TenantID:     tenantID,
		TokenVersion: claimInt64OrZero(mc, "tokenVersion"),
	}
	if v, ok := mc["username"].(string); ok {
		claims.Username = v
	}
	if roles, ok := mc["roleCodes"].([]interface{}); ok {
		for _, r := range roles {
			if s, ok := r.(string); ok {
				claims.RoleCodes = append(claims.RoleCodes, s)
			}
		}
	}
	if v, ok := claimInt64(mc, "groupId"); ok {
		claims.GroupID = &v
	}
	if v, ok := claimInt64(mc, "branchId"); ok {
		claims.BranchID = &v
	}
	if ids, ok := mc["branchIds"].([]interface{}); ok {
		for _, id := range ids {
			if n, ok := claimInt64FromAny(id); ok {
				claims.BranchIDs = append(claims.BranchIDs, n)
			}
		}
	}
	if v, ok := mc["sub"].(string); ok {
		claims.Subject = v
	}
	return claims, mc, nil
}

// claimInt64 accepts JSON numeric claims decoded as float64 / json.Number /
// int64 / int / string, matching JwtUtil.claimLong on the business side.
func claimInt64(claims jwt.MapClaims, key string) (int64, bool) {
	v, ok := claims[key]
	if !ok || v == nil {
		return 0, false
	}
	return claimInt64FromAny(v)
}

func claimInt64OrZero(claims jwt.MapClaims, key string) int64 {
	v, _ := claimInt64(claims, key)
	return v
}

func claimInt64FromAny(v interface{}) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case int64:
		return n, true
	case int:
		return int64(n), true
	case uint64:
		return int64(n), true
	case string:
		var i int64
		_, err := fmt.Sscanf(strings.TrimSpace(n), "%d", &i)
		return i, err == nil
	default:
		return 0, false
	}
}
