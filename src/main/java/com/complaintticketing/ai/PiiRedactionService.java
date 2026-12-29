package com.complaintticketing.ai;

import java.text.Normalizer;
import java.util.List;
import java.util.regex.Pattern;
import org.springframework.stereotype.Service;

@Service
public class PiiRedactionService {

    private static final Pattern FORMAT_CHARACTERS = Pattern.compile("\\p{Cf}");
    private static final List<Mask> MASKS = List.of(
            mask("(?iu)(?<![\\p{L}\\p{N}.!#$%&'*+/=?^_\u0060{|}~-])"
                    + "[\\p{L}\\p{N}.!#$%&'*+/=?^_\u0060{|}~-]{1,64}"
                    + "@[\\p{L}\\p{N}-]{1,63}(?:\\.[\\p{L}\\p{N}-]{1,63})+", "EMAIL"),
            mask("(?i)\\b(?:passport|voter\\s*id|driving\\s*licen[cs]e|national\\s*id|government\\s*id|id\\s*(?:no\\.?|number))"
                    + "\\s*[:#=-]?\\s*(?=[A-Z0-9-]*\\d)[A-Z0-9][A-Z0-9-]{4,24}\\b", "ID"),
            mask("(?i)\\b[A-Z]{5}\\p{Nd}{4}[A-Z]\\b", "PAN"),
            mask("(?<!\\p{Nd})\\+\\p{Nd}{1,3}[ .-]?(?:\\(\\p{Nd}{2,4}\\)[ .-]?)?"
                    + "(?:\\p{Nd}[ .-]?){6,11}\\p{Nd}(?![ .-]?\\p{Nd})", "PHONE"),
            mask("(?<!\\p{Nd})(?:\\p{Nd}[ -]?){12,18}\\p{Nd}(?![ -]?\\p{Nd})", "CARD"),
            mask("(?<!\\p{Nd})\\p{Nd}{4}[ -]?\\p{Nd}{4}[ -]?\\p{Nd}{4}(?!\\p{Nd})", "AADHAAR"),
            mask("(?<!\\p{Nd})(?:\\(\\p{Nd}{3}\\)[ .-]?|\\p{Nd}{3}[ .-]?)"
                    + "\\p{Nd}{3}[ .-]?\\p{Nd}{4}(?!\\p{Nd})", "PHONE"),
            mask("(?<!\\p{Nd})0?\\p{Nd}{5}[ .-]?\\p{Nd}{5}(?!\\p{Nd})", "PHONE")
    );

    public String redact(String text) {
        String result = FORMAT_CHARACTERS.matcher(Normalizer.normalize(text, Normalizer.Form.NFKC)).replaceAll("");
        for (Mask mask : MASKS) {
            result = mask.pattern().matcher(result).replaceAll(mask.replacement());
        }
        return result;
    }

    private static Mask mask(String expression, String type) {
        return new Mask(Pattern.compile(expression), "[" + type + "_REDACTED]");
    }

    private record Mask(Pattern pattern, String replacement) {}
}
