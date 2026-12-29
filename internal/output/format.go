package output

// EffectiveGrantFormat resolves auto/tree/table for grant commands.
func EffectiveGrantFormat(f Format) Format {
	switch f {
	case FormatAuto, FormatTree:
		return FormatTree
	case FormatTable:
		return FormatTable
	default:
		return f
	}
}

// EffectiveFindingsFormat resolves auto/table for findings commands.
func EffectiveFindingsFormat(f Format) Format {
	switch f {
	case FormatAuto, FormatTable:
		return FormatTable
	default:
		return f
	}
}
