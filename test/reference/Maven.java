// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// Maven's order of two versions: ComparableVersion of the maven-artifact
// jar the Maven distribution ships.
import java.io.BufferedReader;
import java.io.InputStreamReader;
import org.apache.maven.artifact.versioning.ComparableVersion;

public class Maven {
    public static void main(String[] args) throws Exception {
        String v = ComparableVersion.class.getPackage().getImplementationVersion();
        System.out.println("# maven-artifact " + v + " ComparableVersion");
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, "UTF-8"));
        for (String line; (line = in.readLine()) != null; ) {
            String[] p = line.split("\t", -1);
            System.out.println(Integer.signum(new ComparableVersion(p[0]).compareTo(new ComparableVersion(p[1]))));
        }
    }
}
