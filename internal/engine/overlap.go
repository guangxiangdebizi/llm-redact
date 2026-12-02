package engine

// Exact-span arbitration leaves partial spans for the byte-protecting union.
func kindPriority(f Finding) int {
	if f.Rule == "unionpay_fallback" {
		return -1
	}
	switch f.Kind {
	case "cn_id_card":
		return 5
	case "cn_uscc":
		return 4
	case "payment_card":
		return 3
	case "cn_mobile":
		return 2
	case "landline":
		return 1
	}
	return 0
}

func suppressOverlaps(fs []Finding) {
	type location struct{ segment, start, end int }
	primary := map[location]int{}
	for i, f := range fs {
		if f.Suppression != "" {
			continue
		}
		key := location{f.Segment, f.Start, f.End}
		j, exists := primary[key]
		if !exists || kindPriority(f) > kindPriority(fs[j]) ||
			kindPriority(f) == kindPriority(fs[j]) && (f.Confidence > fs[j].Confidence ||
				f.Confidence == fs[j].Confidence && f.Kind < fs[j].Kind) {
			primary[key] = i
		}
	}
	for i := range fs {
		f := &fs[i]
		if j, ok := primary[location{f.Segment, f.Start, f.End}]; ok && i != j {
			// A lower-priority classifier must not weaken an explicit block.
			if f.Suppression == "" && rank(f.Action) > rank(fs[j].Action) {
				fs[j].Action, fs[j].WouldAction = f.Action, f.WouldAction
			}
			if f.Suppression == "" && f.Action == Redact {
				fs[j].noRestore = fs[j].noRestore || f.noRestore
				fs[j].secret = fs[j].secret || f.secret
			}
			f.Suppression = "overlapped_by:" + string(fs[j].Kind)
			f.Action = Allow
		}
	}
	for i := range fs {
		f := &fs[i]
		if f.Kind != "email" && f.Rule != "unionpay_fallback" {
			continue
		}
		for j, winner := range fs {
			if i == j || winner.Segment != f.Segment || winner.Start >= f.End || winner.End <= f.Start {
				continue
			}
			if f.Kind == "email" && winner.Rule == "url_password" ||
				f.Rule == "unionpay_fallback" && f.Suppression == "" && winner.Suppression == "" {
				f.Suppression = "overlapped_by:" + string(winner.Kind)
				f.Action = Allow
				break
			}
		}
	}
}
