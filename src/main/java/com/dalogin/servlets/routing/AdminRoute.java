package com.dalogin.servlets.routing;

import jakarta.servlet.http.HttpServletRequest;

public sealed interface AdminRoute permits AdminRoute.GetUser, AdminRoute.callGetNewsScreen, AdminRoute.callPutNewsScreen,
        AdminRoute.GetNewsEventsSummary, AdminRoute.GetNewsEventsDetails, AdminRoute.MarkNewsEventsRead,
        AdminRoute.DeleteNewsEventMessage, AdminRoute.MethodNotAllowed {

    record GetUser() implements AdminRoute {}
    record callGetNewsScreen() implements AdminRoute {}
    record callPutNewsScreen() implements AdminRoute {}
    record GetNewsEventsSummary() implements AdminRoute {}
    record GetNewsEventsDetails() implements AdminRoute {}
    record MarkNewsEventsRead() implements AdminRoute {}
    record DeleteNewsEventMessage() implements AdminRoute {}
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

            case "/admin/news-events/summary" -> switch (method) {
                case "GET" -> new GetNewsEventsSummary();
                default -> new MethodNotAllowed("GET");
            };

            case "/admin/news-events/details" -> switch (method) {
                case "POST" -> new GetNewsEventsDetails();
                default -> new MethodNotAllowed("POST");
            };

            case "/admin/news-events/mark-read" -> switch (method) {
                case "POST" -> new MarkNewsEventsRead();
                default -> new MethodNotAllowed("POST");
            };

            case "/admin/news-events" -> switch (method) {
                case "DELETE" -> new DeleteNewsEventMessage();
                default -> new MethodNotAllowed("DELETE");
            };

            default -> null;
        };
    }

    static AdminRoute resolve(HttpServletRequest request) {
        return resolve(request.getServletPath(), request.getMethod());
    }
}
