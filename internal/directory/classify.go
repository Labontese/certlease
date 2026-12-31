package directory

// Classify lists the reasons next widens access over old and the reasons it
// narrows it (04-08). It is not written yet: it answers both lists with one
// reason that says so.
func Classify(old, next *Directory) (widening, narrowing []string) {
	return []string{"unclassified"}, []string{"unclassified"}
}
