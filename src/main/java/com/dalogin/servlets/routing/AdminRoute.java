package com.dalogin.servlets.routing;

import jakarta.servlet.http.HttpServletRequest;

public sealed interface AdminRoute permits AdminRoute.GetUser, AdminRoute.callGetNewsScreen, AdminRoute.callPutNewsScreen, AdminRoute.MethodNotAllowed {

    record GetUser() implements AdminRoute {}
    record callGetNewsScreen() implements AdminRoute {}
    record callPutNewsScreen() implements AdminRoute {}
    record MethodNotAllowed(String allowedMethods) implements AdminRoute {}

    static AdminRoute resolve(String path, String method) {
        return switch (path) {
            case "/admin" -> switch (method) {
                case "GET" -> new GetUser();
                default -> new MethodNotAllowed("GET");
            };

            case "/admin/newsSettings/screen" -> switch (method) {
                case "GET" -> new callGetNewsScreen();
                case "PUT" -> new callPutNewsScreen();
                default -> new MethodNotAllowed("GET, PUT");
            };

            default -> null;
        };
    }

    static AdminRoute resolve(HttpServletRequest request) {
        return resolve(request.getServletPath(), request.getMethod());
    }
}
