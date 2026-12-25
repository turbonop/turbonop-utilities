package shapes;

/** Its area, for the interface, is its superclass's. */
public class Circle extends Round implements Shape {
    public Circle(double radius) {
        super(radius);
    }

    @Override
    int corners() {
        return 1;
    }

    /** Not an override: a private method isn't. */
    int secret() {
        return 3;
    }

    /** Nor is a static one. */
    static int count() {
        return 4;
    }
}
