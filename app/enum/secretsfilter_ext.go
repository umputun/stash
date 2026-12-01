package enum

// Next returns the next secrets filter in the cycle: all -> secrets -> keys -> all.
func (s SecretsFilter) Next() SecretsFilter {
	return SecretsFilterValues[(s.Index()+1)%len(SecretsFilterValues)]
}
