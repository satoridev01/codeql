package com.example.vulnapp;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Integer arithmetic ({@code + - *}, usual precedence), parsed here: what the safe twins of the
 * expression-language routes accept instead of evaluating code.
 */
final class Arithmetic {

    private static final Pattern EXPRESSION = Pattern.compile("\\s*\\d{1,9}(\\s*[-+*]\\s*\\d{1,9})*\\s*");
    private static final Pattern TOKEN = Pattern.compile("\\d+|[-+*]");

    private Arithmetic() {}

    /** Returns the value of {@code expression}, or null when it is not integer arithmetic. */
    static Long evaluate(String expression) {
        if (!EXPRESSION.matcher(expression).matches()) {
            return null;
        }
        Matcher tokens = TOKEN.matcher(expression);
        tokens.find();
        long total = 0;
        long sign = 1;
        long product = Long.parseLong(tokens.group());
        while (tokens.find()) {
            String operator = tokens.group();
            tokens.find();
            long operand = Long.parseLong(tokens.group());
            if (operator.equals("*")) {
                product *= operand;
            } else {
                total += sign * product;
                sign = operator.equals("+") ? 1 : -1;
                product = operand;
            }
        }
        return total + sign * product;
    }
}
