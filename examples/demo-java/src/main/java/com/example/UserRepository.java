package com.example;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

/**
 * Deliberately vulnerable sample for the scanner pipeline.
 *
 * It is not meant to compile against a servlet container: semgrep reads source,
 * trivy reads the pom, and neither needs a build to run.
 */
public class UserRepository {

    private final Connection connection;
    private static final String ADMIN_PASSWORD = "admin123";

    public UserRepository(Connection connection) {
        this.connection = connection;
    }

    /** CWE-89: the query is built by concatenation. */
    public String findByName(String name) throws Exception {
        String sql = "select display_name from users where name = '" + name + "'";
        try (Statement st = connection.createStatement();
             ResultSet rs = st.executeQuery(sql)) {
            return rs.next() ? rs.getString(1) : null;
        }
    }

    /** CWE-78: user input reaches a shell command. */
    public void exportTo(String path) throws Exception {
        Runtime.getRuntime().exec("tar -czf backup.tgz " + path);
    }

    /** CWE-798: credential in source. */
    public boolean isAdmin(String candidate) {
        return ADMIN_PASSWORD.equals(candidate);
    }
}
