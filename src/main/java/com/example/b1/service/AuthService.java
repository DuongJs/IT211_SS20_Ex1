package com.example.b1.service;

import com.example.b1.dto.AuthRequest;
import com.example.b1.dto.AuthResponse;
import com.example.b1.dto.RefreshRequest;
import com.example.b1.entity.Employee;
import com.example.b1.entity.Token;
import com.example.b1.repository.EmployeeRepository;
import com.example.b1.repository.TokenRepository;
import com.example.b1.security.CustomUserDetails;
import com.example.b1.security.JwtService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final EmployeeRepository employeeRepository;
    private final TokenRepository tokenRepository;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;

    @Transactional
    public AuthResponse login(AuthRequest request) {
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getUsername(),
                        request.getPassword()
                )
        );
        var employee = employeeRepository.findByUsername(request.getUsername())
                .orElseThrow();

        CustomUserDetails userDetails = new CustomUserDetails(employee);

        // Trích xuất roles sử dụng Stream API
        List<String> roles = userDetails.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toList());

        Map<String, Object> extraClaims = new HashMap<>();
        extraClaims.put("roles", roles);

        var accessToken = jwtService.generateAccessToken(userDetails, extraClaims);
        var refreshToken = jwtService.generateRefreshToken(userDetails);

        saveUserToken(employee, accessToken, Token.TokenType.BEARER);
        saveUserToken(employee, refreshToken, Token.TokenType.REFRESH);

        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .build();
    }

    private void saveUserToken(Employee employee, String jwtToken, Token.TokenType tokenType) {
        var token = Token.builder()
                .employee(employee)
                .tokenValue(jwtToken)
                .tokenType(tokenType)
                .expired(false)
                .revoked(false)
                .build();
        tokenRepository.save(token);
    }

    @Transactional
    public AuthResponse refreshToken(RefreshRequest request) {
        final String refreshToken = request.getRefreshToken();

        if (refreshToken == null) {
            throw new RuntimeException("Refresh token is missing");
        }

        var tokenObj = tokenRepository.findByTokenValue(refreshToken)
                .orElseThrow(() -> new RuntimeException("Refresh token does not exist"));

        if (tokenObj.isExpired() || tokenObj.isRevoked() || tokenObj.getTokenType() != Token.TokenType.REFRESH) {
            throw new RuntimeException("Invalid refresh token");
        }

        String username = jwtService.extractUsername(refreshToken);
        if (username != null) {
            var employee = employeeRepository.findByUsername(username)
                    .orElseThrow();
            CustomUserDetails userDetails = new CustomUserDetails(employee);

            if (jwtService.isTokenValid(refreshToken, userDetails)) {
                List<String> roles = userDetails.getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority)
                        .collect(Collectors.toList());

                Map<String, Object> extraClaims = new HashMap<>();
                extraClaims.put("roles", roles);

                var accessToken = jwtService.generateAccessToken(userDetails, extraClaims);
                saveUserToken(employee, accessToken, Token.TokenType.BEARER);

                return AuthResponse.builder()
                        .accessToken(accessToken)
                        .refreshToken(refreshToken)
                        .build();
            }
        }
        throw new RuntimeException("Invalid refresh token");
    }

    @Transactional
    public void logout(String authHeader) {
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            return;
        }

        String jwt = authHeader.substring(7);
        String username = jwtService.extractUsername(jwt);
        if(username == null) return;

        Employee employee = employeeRepository.findByUsername(username).orElse(null);
        if(employee == null) return;

        var validUserTokens = tokenRepository.findAllValidTokenByUser(employee.getId());
        if (validUserTokens.isEmpty())
            return;

        // Sử dụng Stream API cập nhật toàn bộ cờ revoked và expired thành true
        validUserTokens.stream().forEach(token -> {
            token.setExpired(true);
            token.setRevoked(true);
        });

        tokenRepository.saveAll(validUserTokens);
        SecurityContextHolder.clearContext();
    }
}

