package other;

import shapes.Circle;

/** Loads native libraries, by name and by path. */
public class Main {
    private static final String PAINT = "paint";

    static {
        System.loadLibrary(PAINT);
    }

    static native void draw(double area);

    static void load(String name) {
        System.loadLibrary(name);
    }

    static void more(boolean large) {
        Runtime.getRuntime().loadLibrary("extra");
        System.load("/opt/shapes/libfast.so");
        load("passed");
        System.loadLibrary(large ? "large" : "small");
        String name = "kept";
        System.loadLibrary(name);
    }

    public static void main(String[] arguments) {
        more(arguments.length > 1);
        draw(Pie.total(new Circle(1), new Pie(2)));
    }
}
