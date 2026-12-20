package android.net;

/** Stub shadowing android.net.RouteInfo for its @SystemApi constructor. Compile only. */
public final class RouteInfo {
    public static final int RTN_UNICAST = 1;
    public RouteInfo(IpPrefix destination, java.net.InetAddress gateway, String iface, int type) {
        throw new RuntimeException("stub");
    }
}
