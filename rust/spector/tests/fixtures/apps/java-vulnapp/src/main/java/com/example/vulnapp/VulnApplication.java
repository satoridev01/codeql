package com.example.vulnapp;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * java-vulnapp: a deliberately vulnerable Spring Boot service used as a spector fixture.
 *
 * <p>The routes are in {@link VulnController}. The service listens on $HOST:$PORT (0.0.0.0,
 * port 8080 by default; see application.properties) and reads its files relative to the
 * directory it is started in (public/). Never deploy this program.
 */
@SpringBootApplication
public class VulnApplication {

    public static void main(String[] args) {
        SpringApplication.run(VulnApplication.class, args);
    }
}
