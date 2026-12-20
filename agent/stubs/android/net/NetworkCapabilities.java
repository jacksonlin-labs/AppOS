package android.net;

/** Stub shadowing android.net.NetworkCapabilities for its @SystemApi Builder. Compile only. */
public final class NetworkCapabilities {
    public static final int TRANSPORT_ETHERNET = 3;
    public static final int NET_CAPABILITY_NOT_METERED = 11;
    public static final int NET_CAPABILITY_INTERNET = 12;
    public static final int NET_CAPABILITY_NOT_RESTRICTED = 13;
    public static final int NET_CAPABILITY_TRUSTED = 14;
    public static final int NET_CAPABILITY_NOT_VPN = 15;
    public static final int NET_CAPABILITY_NOT_ROAMING = 18;
    public static final int NET_CAPABILITY_NOT_CONGESTED = 20;
    public static final int NET_CAPABILITY_NOT_SUSPENDED = 21;
    public static final int NET_CAPABILITY_NOT_VCN_MANAGED = 28;
    private NetworkCapabilities() { throw new RuntimeException("stub"); }
    public static final class Builder {
        public Builder() { throw new RuntimeException("stub"); }
        public Builder addTransportType(int transportType) { throw new RuntimeException("stub"); }
        public Builder addCapability(int capability) { throw new RuntimeException("stub"); }
        public Builder setLinkUpstreamBandwidthKbps(int upKbps) { throw new RuntimeException("stub"); }
        public Builder setLinkDownstreamBandwidthKbps(int downKbps) { throw new RuntimeException("stub"); }
        public NetworkCapabilities build() { throw new RuntimeException("stub"); }
    }
}
