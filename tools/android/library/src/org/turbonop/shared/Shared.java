package org.turbonop.shared;

/** What several programs here use. */
public final class Shared {
    private Shared() {}

    /** Two of {@code value}. */
    public static int twice(int value) {
        int sum = 0;
        for (int i = 0; i < 2; i++) {
            sum += value;
        }
        return sum;
    }

    /** What to say to {@code name}. */
    public static String greeting(String name) {
        return "Hello, " + name;
    }
}
