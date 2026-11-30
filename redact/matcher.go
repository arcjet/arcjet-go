package redact

// replacementMatcher finds replacement texts in a string in time linear in its
// length, however long or many the texts are.
//
// It is an Aho-Corasick automaton over the reversed texts. Scanning the string
// backwards through it gives, at each position, the longest text that starts
// there; a forward pass then takes the leftmost and longest one and resumes
// after it.
type replacementMatcher struct {
	nodes []acNode
}

type acNode struct {
	next map[byte]int32
	// fail is the node for the longest proper suffix of this node's string
	// that is also in the automaton.
	fail int32
	// longest is the length of the longest text that is a suffix of this
	// node's string (reversed: a prefix of what follows the position), or 0.
	longest int32
	depth   int32
}

type replacementMatch struct {
	start int
	text  string
}

// newReplacementMatcher builds a matcher for texts. Empty texts are ignored.
func newReplacementMatcher(texts []string) *replacementMatcher {
	nodes := []acNode{{next: map[byte]int32{}}}
	for _, text := range texts {
		if text == "" {
			continue
		}
		node := int32(0)
		for i := len(text) - 1; i >= 0; i-- {
			child, ok := nodes[node].next[text[i]]
			if !ok {
				child = int32(len(nodes))
				nodes = append(nodes, acNode{next: map[byte]int32{}, depth: nodes[node].depth + 1})
				nodes[node].next[text[i]] = child
			}
			node = child
		}
		nodes[node].longest = nodes[node].depth
	}
	// Breadth first, so a node's failure target is final before its children.
	queue := make([]int32, 0, len(nodes))
	for _, child := range nodes[0].next {
		queue = append(queue, child)
	}
	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]
		for b, child := range nodes[node].next {
			fail := nodes[node].fail
			for fail != 0 {
				if _, ok := nodes[fail].next[b]; ok {
					break
				}
				fail = nodes[fail].fail
			}
			if target, ok := nodes[fail].next[b]; ok && target != child {
				nodes[child].fail = target
			}
			if nodes[child].longest == 0 {
				nodes[child].longest = nodes[nodes[child].fail].longest
			}
			queue = append(queue, child)
		}
	}
	return &replacementMatcher{nodes: nodes}
}

// find returns every occurrence in value, left to right and without overlaps.
// At each position the longest text wins, so a replacement that contains
// another is found whole.
func (m *replacementMatcher) find(value string) []replacementMatch {
	if len(m.nodes) == 1 || value == "" {
		return nil
	}
	// longestAt[i] is the length of the longest text that starts at i.
	longestAt := make([]int32, len(value))
	node := int32(0)
	for i := len(value) - 1; i >= 0; i-- {
		b := value[i]
		for {
			if next, ok := m.nodes[node].next[b]; ok {
				node = next
				break
			}
			if node == 0 {
				break
			}
			node = m.nodes[node].fail
		}
		longestAt[i] = m.nodes[node].longest
	}
	var matches []replacementMatch
	for i := 0; i < len(value); {
		length := int(longestAt[i])
		if length == 0 {
			i++
			continue
		}
		matches = append(matches, replacementMatch{start: i, text: value[i : i+length]})
		i += length
	}
	return matches
}
