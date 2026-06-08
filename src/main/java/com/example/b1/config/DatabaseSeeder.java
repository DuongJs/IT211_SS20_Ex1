package com.example.b1.config;

import com.example.b1.entity.Employee;
import com.example.b1.entity.Role;
import com.example.b1.repository.EmployeeRepository;
import com.example.b1.repository.RoleRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.util.HashSet;
import java.util.Set;

@Component
@RequiredArgsConstructor
public class DatabaseSeeder implements CommandLineRunner {

    private final EmployeeRepository employeeRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    public void run(String... args) throws Exception {
        if (roleRepository.count() == 0) {
            Role adminRole = Role.builder().name("ROLE_ADMIN").build();
            Role userRole = Role.builder().name("ROLE_USER").build();
            roleRepository.save(adminRole);
            roleRepository.save(userRole);

            if (employeeRepository.count() == 0) {
                Set<Role> roles = new HashSet<>();
                roles.add(adminRole);
                Employee emp = Employee.builder()
                        .username("admin")
                        .password(passwordEncoder.encode("admin"))
                        .active(true)
                        .roles(roles)
                        .build();
                employeeRepository.save(emp);

                Set<Role> userRoles = new HashSet<>();
                userRoles.add(userRole);
                Employee user = Employee.builder()
                        .username("user")
                        .password(passwordEncoder.encode("user"))
                        .active(true)
                        .roles(userRoles)
                        .build();
                employeeRepository.save(user);
            }
        }
    }
}

