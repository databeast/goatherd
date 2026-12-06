package discovery

import "sort"

type weightedObservation struct {
	obs   observation
	count uint64
}

// hopLayers groups source observations by estimated prior hops.
func hopLayers(observations []weightedObservation, maxHops uint8) []Layer {
	builders := make(map[uint8]*layerBuilder)
	for _, item := range observations {
		_, hops, ok := estimateTTL(item.obs.ttl, maxHops)
		if !ok {
			continue
		}
		if builders[hops] == nil {
			builders[hops] = &layerBuilder{}
		}
		builders[hops].add(item.obs.source, item.obs.ttl, maxHops, item.count)
	}
	keys := make([]int, 0, len(builders))
	for hops := range builders {
		keys = append(keys, int(hops))
	}
	sort.Ints(keys)
	result := make([]Layer, 0, len(keys))
	for _, h := range keys {
		hop := uint8(h)
		result = append(result, builders[hop].result(&hop))
	}
	return result
}
