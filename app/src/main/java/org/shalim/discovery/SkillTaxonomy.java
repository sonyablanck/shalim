package org.shalim.discovery;

import java.util.List;
import java.util.Locale;

/**
 * The shared, coarse skill terms that let a search for "welding" find a hub
 * whose own label says "metal fabrication". Version 1, drafted 10 December
 * 2026: forty terms in seven groups, coarse on purpose (question 10), so that
 * any term is held by several hubs and naming one says little about a hub's
 * people.
 *
 * <p>Ids are stable and never reused: a retired term keeps its id, and a new
 * term gets a new one. Cards carry ids, not labels, so a card fits one frame
 * and a later release can re-word a label without re-issuing every card.
 * Changes ship with releases, like the censor and the trust roots.
 */
public final class SkillTaxonomy {

    public static final int VERSION = 1;

    /** One term: stable id, group, and the label shown. */
    public record Term(int id, String group, String label) {
    }

    private static final List<Term> TERMS = build();

    private SkillTaxonomy() {
    }

    private static List<Term> build() {
        String[][] groups = {
            {"Making and repair", "woodwork", "metalwork and welding", "electrical repair", "electronics",
                "bicycle repair", "vehicle maintenance", "sewing and textiles", "plumbing"},
            {"Home and shelter", "building and construction", "heating and insulation",
                "water collection and filtration", "off-grid power", "general home repair"},
            {"Food and land", "growing food", "foraging", "cooking", "preserving and fermenting", "animal husbandry",
                "seed saving"},
            {"Health and care", "first aid", "childcare", "elder care", "peer mental-health support",
                "disability support", "herbalism"},
            {"Knowledge and communication", "computing and IT help", "digital security", "radio and communications",
                "languages and translation", "teaching and tutoring", "maths and science"},
            {"Community", "legal know-how", "money and benefits advice", "organising and facilitation", "mediation",
                "writing and editing"},
            {"Arts and culture", "music", "visual arts and crafts", "storytelling and performance",
                "photography and film"},
        };
        List<Term> out = new java.util.ArrayList<>();
        int id = 1;
        for (String[] g : groups) {
            for (int i = 1; i < g.length; i++) {
                out.add(new Term(id++, g[0], g[i]));
            }
        }
        return List.copyOf(out);
    }

    public static List<Term> all() {
        return TERMS;
    }

    public static Term byId(int id) {
        return id >= 1 && id <= TERMS.size() ? TERMS.get(id - 1) : null;
    }

    /** The term with this exact label, ignoring case and surrounding space; null if none. */
    public static Term byLabel(String label) {
        if (label == null) {
            return null;
        }
        String l = label.trim().toLowerCase(Locale.ROOT);
        return TERMS.stream().filter(t -> t.label().equals(l)).findFirst().orElse(null);
    }
}
