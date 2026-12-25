package shapes;

/** Not a Shape itself, though it has what one needs. */
public class Round {
    protected final double radius;

    public Round(double radius) {
        this.radius = radius;
    }

    public double area() {
        return Math.PI * radius * radius;
    }

    /** Seen by its own package alone: another's class of one has its own. */
    int corners() {
        return 0;
    }

    private int secret() {
        return 1;
    }

    static int count() {
        return 2;
    }

    public int asked() {
        return corners() + secret() + count();
    }
}
