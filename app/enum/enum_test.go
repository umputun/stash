package enum

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type textEnum interface {
	comparable
	String() string
	Index() int
	MarshalText() ([]byte, error)
}

func checkEnum[T textEnum, P interface {
	*T
	UnmarshalText([]byte) error
}](t *testing.T, values []T, parse func(string) (T, error), must func(string) T, iter func() func(func(T) bool)) {
	t.Helper()
	assert.Equal(t, values, slices.Collect(iter()))
	for range iter() {
		break
	}
	for i, v := range values {
		assert.Equal(t, i, v.Index())
		parsed, err := parse(strings.ToUpper(v.String()))
		require.NoError(t, err)
		assert.Equal(t, v, parsed)
		assert.Equal(t, v, must(v.String()))
		text, err := v.MarshalText()
		require.NoError(t, err)
		var back T
		require.NoError(t, P(&back).UnmarshalText(text))
		assert.Equal(t, v, back)
	}
	_, err := parse("no-such-value")
	require.Error(t, err)
	assert.Panics(t, func() { must("no-such-value") })
	var bad T
	require.Error(t, P(&bad).UnmarshalText([]byte("no-such-value")))
}

func TestEnums_ParseMarshalAndIterate(t *testing.T) {
	t.Run("actor type", func(t *testing.T) { checkEnum(t, ActorTypeValues, ParseActorType, MustActorType, ActorTypeIter) })
	t.Run("audit action", func(t *testing.T) {
		checkEnum(t, AuditActionValues, ParseAuditAction, MustAuditAction, AuditActionIter)
	})
	t.Run("audit result", func(t *testing.T) {
		checkEnum(t, AuditResultValues, ParseAuditResult, MustAuditResult, AuditResultIter)
	})
	t.Run("db type", func(t *testing.T) { checkEnum(t, DbTypeValues, ParseDbType, MustDbType, DbTypeIter) })
	t.Run("permission", func(t *testing.T) { checkEnum(t, PermissionValues, ParsePermission, MustPermission, PermissionIter) })
	t.Run("secrets filter", func(t *testing.T) {
		checkEnum(t, SecretsFilterValues, ParseSecretsFilter, MustSecretsFilter, SecretsFilterIter)
	})
	t.Run("sort mode", func(t *testing.T) { checkEnum(t, SortModeValues, ParseSortMode, MustSortMode, SortModeIter) })
	t.Run("theme", func(t *testing.T) { checkEnum(t, ThemeValues, ParseTheme, MustTheme, ThemeIter) })
	t.Run("view mode", func(t *testing.T) { checkEnum(t, ViewModeValues, ParseViewMode, MustViewMode, ViewModeIter) })
}
