package org.shalim.discovery;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The three skills on a hub's card (decided 10 December 2026): the three
 * <em>best attested</em>, counting the hub's resources and its members
 * together, and only skills attested at least {@link #FLOOR} times.
 *
 * <p>Attestations are counted per taxonomy term: one for each resource that
 * offers it, one for each member who holds it. A term shows only with at
 * least three in total, so a single member's skill never reaches the card,
 * and neither does a single resource. Then the highest totals win; ties go to
 * the term with more members, then the lower id, for a stable card.
 *
 * <p><strong>This reverses an earlier safety decision, on purpose.</strong>
 * The stage 1 design built card themes from resources only, because a lathe
 * cannot be traced to a person and "electronics" on the card of a hub with
 * one electronics hobbyist names them. The floor of three is what makes
 * counting members safe again.
 */
public final class CardSkills {

    public static final int MAX_ON_CARD = 3;

    /** Fewest attestations, resources and members together, for a skill to appear. */
    public static final int FLOOR = 3;

    private CardSkills() {
    }

    /**
     * @param resourceTerms taxonomy label of each resource-derived skill, one
     *                      entry per resource that offers it
     * @param memberTerms   taxonomy label to the number of distinct members
     *                      who hold it
     * @return up to three taxonomy ids, best attested first
     */
    public static List<Integer> choose(List<String> resourceTerms, Map<String, Integer> memberTerms) {
        Map<Integer, int[]> count = new HashMap<>(); // id -> {resources, members}
        if (resourceTerms != null) {
            for (String label : resourceTerms) {
                SkillTaxonomy.Term t = SkillTaxonomy.byLabel(label);
                if (t != null) {
                    count.computeIfAbsent(t.id(), k -> new int[2])[0]++;
                }
            }
        }
        if (memberTerms != null) {
            for (Map.Entry<String, Integer> e : memberTerms.entrySet()) {
                SkillTaxonomy.Term t = SkillTaxonomy.byLabel(e.getKey());
                if (t != null && e.getValue() != null && e.getValue() > 0) {
                    count.computeIfAbsent(t.id(), k -> new int[2])[1] += e.getValue();
                }
            }
        }
        List<Integer> ids = new ArrayList<>();
        count.forEach((id, c) -> {
            if (c[0] + c[1] >= FLOOR) {
                ids.add(id);
            }
        });
        ids.sort(Comparator.<Integer>comparingInt(id -> -(count.get(id)[0] + count.get(id)[1]))
                .thenComparingInt(id -> -count.get(id)[1])
                .thenComparingInt(id -> id));
        return List.copyOf(ids.subList(0, Math.min(MAX_ON_CARD, ids.size())));
    }
}
