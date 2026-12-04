package enum

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSecretsFilter_Next(t *testing.T) {
	tests := []struct {
		current  SecretsFilter
		expected SecretsFilter
	}{
		{SecretsFilterAll, SecretsFilterSecretsOnly},
		{SecretsFilterSecretsOnly, SecretsFilterKeysOnly},
		{SecretsFilterKeysOnly, SecretsFilterAll},
	}

	for _, tc := range tests {
		t.Run(tc.current.String()+"->"+tc.expected.String(), func(t *testing.T) {
			assert.Equal(t, tc.expected, tc.current.Next())
		})
	}
}
