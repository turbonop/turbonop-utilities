package shapes;

/** What a drawing is made of. */
public interface Shape {
    double area();

    default String name() {
        return "shape";
    }
}
