package com.recast.sample;

public final class HelloApp {
    private HelloApp() {}

    public static int computeChecksum(int value) {
        return (value * 31) + 7;
    }

    public static void main(String[] args) {
        int input = args.length > 0 ? Integer.parseInt(args[0]) : 5;
        System.out.println("HelloApp checksum=" + computeChecksum(input));
    }
}
