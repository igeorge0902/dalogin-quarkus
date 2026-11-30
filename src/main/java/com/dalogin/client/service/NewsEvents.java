package com.dalogin.client.service;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

/** mbook News Events operations; the owner is always the forwarded session {@code user} header. */
@Path("/rest/news-events")
@Produces(MediaType.APPLICATION_JSON)
public interface NewsEvents {
    @GET
    @Path("/summary")
    Response getSummary(@QueryParam("includeRead") boolean includeRead);

    @POST
    @Path("/details")
    @Consumes(MediaType.APPLICATION_JSON)
    Response postDetails(String json);

    @POST
    @Path("/mark-read")
    @Consumes(MediaType.APPLICATION_JSON)
    Response postMarkRead(String json);

    @DELETE
    Response deleteMessage(@QueryParam("eventId") String eventId);
}
