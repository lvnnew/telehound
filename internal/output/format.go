package output

// EffectiveGrantFormat resolves auto/tree/table/compact for grant commands.
// Auto defaults to compact summaries; use --full or --format tree for the grant tree.
func EffectiveGrantFormat(f Format) Format {
	switch f {
	case FormatAuto, FormatCompact:
		return FormatCompact
	case FormatTree:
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
