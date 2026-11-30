package com.dalogin.servlets;

import com.dalogin.SystemConstants;
import com.dalogin.client.ServiceClient;
import com.dalogin.persistence.account.AccountManager;
import com.dalogin.persistence.devicesession.DeviceSessionManager;
import com.dalogin.servlets.responsemap.AdminResponses;
import com.dalogin.servlets.responsemap.NewsEventsResponses;
import com.dalogin.servlets.routing.AdminRoute;
import jakarta.inject.Inject;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.json.JSONArray;

import java.io.IOException;
import java.io.StringWriter;
import java.security.KeyManagementException;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

@WebServlet(urlPatterns = {"/admin", "/admin/newsSettings/screen", "/admin/news-events/summary",
        "/admin/news-events/details", "/admin/news-events/mark-read", "/admin/news-events"}, name = "AdminServlet")
public class AdminServlet extends HttpServlet {
    private static final long serialVersionUID = 5570497466931245289L;
    private static final Logger log = Logger.getLogger(AdminServlet.class);
    private static final String NEWS_SCREEN_PATH = "/admin/newsSettings/screen";
    private static final String NEWS_EVENTS_PATH = "/admin/news-events";

    @Inject
    AccountManager accountManager;

    @Inject
    DeviceSessionManager deviceSessionManager;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        if (isNewsSettingsRequest(request)) {
            response.setHeader("Allow", "GET, PUT");
            AdminResponses.error(response, 405, "Method not allowed");
            return;
        }
        processRequest(request, response);
    }

    private boolean isNewsSettingsRequest(HttpServletRequest request) {
        return NEWS_SCREEN_PATH.equals(request.getServletPath()) && request.getPathInfo() == null;
    }

    @Override
    protected void doPut(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        if (isNewsSettingsRequest(request)) {
            processRequest(request, response);
            return;
        }
        super.doPut(request, response);
    }

    @Override
    protected void doDelete(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        // Only the exact news-events message mapping accepts DELETE; other mappings keep the default.
        if (NEWS_EVENTS_PATH.equals(request.getServletPath()) && request.getPathInfo() == null) {
            processRequest(request, response);
            return;
        }
        super.doDelete(request, response);
    }

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        processRequest(request, response);
    }

    private void processRequest(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        String servletName = getServletName();
        String method = request.getMethod();
        String uri = request.getRequestURI();
        log.debugf("HTTP request started: servlet=%s, method=%s, uri=%s", servletName, method, uri);
        try {
        response.setContentType("text/html;charset=UTF-8");
        HttpSession session = request.getSession(false);
        String sessionId = Optional.ofNullable(request.getParameter("JSESSIONID")).orElseGet(() -> session != null ? session.getId() : null);
        log.debug("Session identifier resolved for admin flow");

            try {
                performTask(request, response, session);
            } catch (Exception e) {
                log.error("Error during task execution", e);
                AdminResponses.error(response, 502, "Internal server error");
            }
        } finally {
            log.debugf("HTTP request completed: method=%s, uri=%s, status=%d", method, uri, response.getStatus());
        }
    }

    private void performTask(HttpServletRequest request, HttpServletResponse response, HttpSession session) throws Exception {
        if (session == null) {
            AdminResponses.error(response, 502, "Session is invalid");
            return;
        }

        String deviceId = (String) session.getAttribute("deviceId");
        String user = (String) session.getAttribute("user");

        if (deviceId == null || user == null) {
            AdminResponses.error(response, 502, "Missing deviceId or user in session");
            return;
        }

        String token = deviceSessionManager.getToken(deviceId);
        String activationResponse = accountManager.checkActivation(user);

        if ("S".equals(activationResponse)) {
            handleActivationRequired(request, response, session, deviceId, user, token);
        } else if (token != null) {
            mainAdminServiceDispatcher(request, response, session, deviceId, user, token);
        } else {
            AdminResponses.error(response, 502, "Invalid token or session");
        }
    }

    private void handleActivationRequired(HttpServletRequest request, HttpServletResponse response, HttpSession session,
                                           String deviceId, String user, String token)
            throws ServletException, IOException, CertificateException, KeyStoreException, NoSuchAlgorithmException, KeyManagementException {
        List<String> token2;
        try {
            token2 = deviceSessionManager.getToken2(deviceId);
        } catch (Exception e) {
            log.error("Error fetching token2", e);
            AdminResponses.error(response, 502, "User does not bear valid parameters");
            return;
        }

        AdminResponses.prepareActivationRequired(response, token2.get(0));
        Map<String, String> attributes = buildAttributes(session, user, token2.get(0));
        callUserService(response, request, user, token, attributes);
    }

    private void mainAdminServiceDispatcher(HttpServletRequest request, HttpServletResponse response, HttpSession session, String deviceId, String user, String token)
            throws ServletException, IOException, CertificateException, KeyStoreException, NoSuchAlgorithmException, KeyManagementException {

        List<String> token2;
        try {
            token2 = deviceSessionManager.getToken2(deviceId);
        } catch (Exception e) {
            log.error("Error fetching token2", e);
            throw new ServletException(e.getCause().toString());
        }

        Map<String, String> attributes = buildAttributes(session, user, token2.get(0));

        AdminRoute route = AdminRoute.resolve(request);
        switch (route) {
            case AdminRoute.GetUser ignored -> callUserService(response, request, user, token, attributes);
            case AdminRoute.callGetNewsScreen ignored -> callGetNewsSettingsService(response, request, attributes);
            case AdminRoute.callPutNewsScreen ignored -> callPutNewsSettingsService(response, request, attributes);
            case AdminRoute.GetNewsEventsSummary ignored -> callNewsEventsSummaryService(response, request, attributes);
            case AdminRoute.GetNewsEventsDetails ignored -> callNewsEventsDetailsService(response, request, attributes);
            case AdminRoute.MarkNewsEventsRead ignored -> callNewsEventsMarkReadService(response, request, attributes);
            case AdminRoute.DeleteNewsEventMessage ignored -> callDeleteNewsEventService(response, request, attributes);
            case AdminRoute.MethodNotAllowed methodNotAllowed -> {
                response.setHeader("Allow", methodNotAllowed.allowedMethods());
                response.sendError(HttpServletResponse.SC_METHOD_NOT_ALLOWED);
            }
        }
    }

    private Map<String, String> buildAttributes(HttpSession session, String user, String token2) {
        Map<String, String> attributes = new HashMap<>();
        attributes.put("user", user);
        attributes.put("token2", token2);
        attributes.put("TIME_", String.valueOf(session.getCreationTime()));
        return attributes;
    }

    private void callUserService(HttpServletResponse response, HttpServletRequest request, String user, String token, Map<String, String> attributes)
            throws IOException, CertificateException, KeyStoreException, NoSuchAlgorithmException, KeyManagementException {
        String serviceUrl = SystemConstants.getServiceUrl();
        ServiceClient client = new ServiceClient(serviceUrl + "/mbook-1", request, attributes);
        Response apiResponse = client.callGetData(user.trim(), token.trim());
        String responseBody = apiResponse.readEntity(String.class);
        client.close();

        AdminResponses.downstreamBody(response, responseBody);
    }

    private void callGetNewsSettingsService(HttpServletResponse response, HttpServletRequest request, Map<String, String> attributes)
        throws IOException, CertificateException, KeyStoreException,
               NoSuchAlgorithmException, KeyManagementException {

        ServiceClient client = new ServiceClient(SystemConstants.getServiceUrl() + "/mbook-1", request, attributes);

        try {
            forwardNewsSettingsResponse(response, client.callGetNewsScreen());
            }
        finally {
            client.close();
        }
    }

    private void callPutNewsSettingsService(HttpServletResponse response, HttpServletRequest request, Map<String, String> attributes)
        throws IOException, CertificateException, KeyStoreException,
               NoSuchAlgorithmException, KeyManagementException {

        ServiceClient client = new ServiceClient(SystemConstants.getServiceUrl() + "/mbook-1", request, attributes);

        try {
            StringWriter body = new StringWriter();
            request.getReader().transferTo(body);
            forwardNewsSettingsResponse(response, client.callPutNewsScreen(body.toString()));
        }
        finally {
            client.close();
        }
    }

    private void forwardNewsSettingsResponse(HttpServletResponse response, Response apiResponse) throws IOException {

        try (Response upstream = apiResponse) {
            int status = upstream.getStatus();

            String contentType = upstream.getMediaType() == null ? "application/json" : upstream.getMediaType().toString();
            String responseBody = upstream.hasEntity() ? upstream.readEntity(String.class) : "";

            AdminResponses.newsSettingsDownstream(response, status, contentType, responseBody);
        }
    }

    // ── News Events. The owner is always the session user forwarded via ServiceClient/RequestFilter. ──

    private void callNewsEventsSummaryService(HttpServletResponse response, HttpServletRequest request, Map<String, String> attributes)
        throws IOException, CertificateException, KeyStoreException,
               NoSuchAlgorithmException, KeyManagementException {

        boolean includeRead = Boolean.parseBoolean(request.getParameter("includeRead"));

        ServiceClient client = new ServiceClient(SystemConstants.getServiceUrl() + "/mbook-1", request, attributes);
        try {
            forwardNewsEventsResponse(response, client.callGetNewsEventsSummary(includeRead));
        } finally {
            client.close();
        }
    }

    private void callNewsEventsMarkReadService(HttpServletResponse response, HttpServletRequest request, Map<String, String> attributes)
        throws IOException, CertificateException, KeyStoreException,
               NoSuchAlgorithmException, KeyManagementException {

        ServiceClient client = new ServiceClient(SystemConstants.getServiceUrl() + "/mbook-1", request, attributes);
        try {
            StringWriter body = new StringWriter();
            request.getReader().transferTo(body);
            forwardNewsEventsResponse(response, client.callPostNewsEventsMarkRead(body.toString()));
        } finally {
            client.close();
        }
    }

    private void callDeleteNewsEventService(HttpServletResponse response, HttpServletRequest request, Map<String, String> attributes)
        throws IOException, CertificateException, KeyStoreException,
               NoSuchAlgorithmException, KeyManagementException {

        ServiceClient client = new ServiceClient(SystemConstants.getServiceUrl() + "/mbook-1", request, attributes);
        try {
            // eventId is forwarded as-is (omitted when absent); mbook binds it as an int.
            forwardNewsEventsResponse(response, client.callDeleteNewsEvent(request.getParameter("eventId")));
        } finally {
            client.close();
        }
    }

    /**
     * Reads the entire mbook details response, closes the upstream response and client, and only
     * then streams NDJSON. Upstream non-200 responses pass through unchanged; transport failures
     * and a 200 body without an {@code eventDetails} array are answered with 502 before streaming.
     */
    private void callNewsEventsDetailsService(HttpServletResponse response, HttpServletRequest request, Map<String, String> attributes)
        throws IOException, CertificateException, KeyStoreException,
               NoSuchAlgorithmException, KeyManagementException {

        StringWriter body = new StringWriter();
        request.getReader().transferTo(body);

        JSONArray eventDetails;
        ServiceClient client = new ServiceClient(SystemConstants.getServiceUrl() + "/mbook-1", request, attributes);
        try (Response upstream = client.callPostNewsEventsDetails(body.toString())) {
            int status = upstream.getStatus();
            String contentType = upstream.getMediaType() == null ? "application/json" : upstream.getMediaType().toString();
            String responseBody = upstream.hasEntity() ? upstream.readEntity(String.class) : "";
            if (status != HttpServletResponse.SC_OK) {
                AdminResponses.newsSettingsDownstream(response, status, contentType, responseBody);
                return;
            }
            eventDetails = NewsEventsResponses.eventDetails(responseBody);
        } catch (RuntimeException e) {
            log.error("News events details upstream call failed", e);
            AdminResponses.error(response, HttpServletResponse.SC_BAD_GATEWAY, "Bad gateway");
            return;
        } finally {
            client.close();
        }

        streamNewsEventDetails(response, eventDetails);
    }

    /** One {@code detail} frame per event, then exactly one {@code complete} frame; never {@code complete} on failure. */
    private void streamNewsEventDetails(HttpServletResponse response, JSONArray eventDetails) {
        try {
            NewsEventsResponses.prepareStream(response);
            ServletOutputStream output = response.getOutputStream();
            for (int i = 0; i < eventDetails.length(); i++) {
                NewsEventsResponses.writeFrame(output, NewsEventsResponses.detailFrame(eventDetails.getJSONObject(i)));
                response.flushBuffer();
            }
            NewsEventsResponses.writeFrame(output, NewsEventsResponses.completeFrame());
            response.flushBuffer();
        } catch (IOException e) {
            // Broken client connection: stop. EOF without a terminal record means interruption.
            log.debug("News events details stream interrupted", e);
        } catch (RuntimeException e) {
            log.error("News events details stream failed", e);
            failNewsEventsStream(response);
        }
    }

    private void failNewsEventsStream(HttpServletResponse response) {
        try {
            if (!response.isCommitted()) {
                response.reset();
                AdminResponses.error(response, HttpServletResponse.SC_BAD_GATEWAY, "Bad gateway");
                return;
            }
            // Partial failure on a still-writable stream: one terminal error record.
            NewsEventsResponses.writeFrame(response.getOutputStream(), NewsEventsResponses.errorFrame());
            response.flushBuffer();
        } catch (IOException | RuntimeException e) {
            log.debug("Unable to report news events stream failure", e);
        }
    }

    /** Passes mbook status and body through; a {@code 204} stays bodyless. */
    private void forwardNewsEventsResponse(HttpServletResponse response, Response apiResponse) throws IOException {
        try (Response upstream = apiResponse) {
            int status = upstream.getStatus();
            if (status == HttpServletResponse.SC_NO_CONTENT) {
                response.setStatus(HttpServletResponse.SC_NO_CONTENT);
                return;
            }
            String contentType = upstream.getMediaType() == null ? "application/json" : upstream.getMediaType().toString();
            String responseBody = upstream.hasEntity() ? upstream.readEntity(String.class) : "";
            AdminResponses.newsSettingsDownstream(response, status, contentType, responseBody);
        }
    }
}
