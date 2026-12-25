package other;

import shapes.Circle;
import shapes.Shape;

/** A circle less a slice, in another package. */
public class Pie extends Circle {
    public Pie(double radius) {
        super(radius);
    }

    @Override
    public double area() {
        return super.area() * 0.75;
    }

    @Override
    public String name() {
        return "pie";
    }

    /** Not an override: the one it has the name of is its package's. */
    int corners() {
        return 3;
    }

    static double total(Shape... shapes) {
        double total = 0;
        for (Shape s : shapes) {
            total += s.area();
        }
        return total;
    }
}
