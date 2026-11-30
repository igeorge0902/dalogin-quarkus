package com.dalogin.servlets.responsemap;

import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.http.HttpServletResponse;
import org.json.JSONArray;
import org.json.JSONObject;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * News Events gateway operations for {@code AdminServlet}: extraction of the mbook details array
 * and the NDJSON frames streamed to the client. Outer {@code recordType} describes the frame;
 * the inner {@code eventType} is the screening action from Kafka.
 */
public final class NewsEventsResponses {

    public static final String NDJSON = "application/x-ndjson";

    private NewsEventsResponses() {
    }

    /**
     * Returns the {@code eventDetails} array of the mbook {@code {"eventDetails":[…]}} response body.
     * mbook owns the content of the details; they are streamed on unchanged.
     *
     * @throws org.json.JSONException when the body is not a JSON object or has no {@code eventDetails} array
     */
    public static JSONArray eventDetails(String body) {
        return new JSONObject(body).getJSONArray("eventDetails");
    }

    /** Sets the streaming headers; the caller then writes frames and flushes after each one. */
    public static void prepareStream(HttpServletResponse response) {
        response.setStatus(HttpServletResponse.SC_OK);
        response.setContentType(NDJSON);
        response.setCharacterEncoding("UTF-8");
        response.setHeader("Cache-Control", "no-store");
    }

    /** {@code {"recordType":"detail","eventDetails":{…}}} carrying one unchanged mbook detail object. */
    public static JSONObject detailFrame(JSONObject eventDetail) {
        return new JSONObject().put("recordType", "detail").put("eventDetails", eventDetail);
    }

    public static JSONObject completeFrame() {
        return new JSONObject().put("recordType", "complete");
    }

    public static JSONObject errorFrame() {
        return new JSONObject().put("recordType", "error");
    }

    /** Writes one UTF-8 NDJSON line. */
    public static void writeFrame(ServletOutputStream output, JSONObject frame) throws IOException {
        output.write(frame.toString().getBytes(StandardCharsets.UTF_8));
        output.write('\n');
    }
}
