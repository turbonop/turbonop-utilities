package fixture.shapes;
/** A circle. */
public class Circle {
    public double radius = 1;
    public double area() { return 3.25 * radius * radius; }
    public static Circle unit() { return new Circle(); }
}
