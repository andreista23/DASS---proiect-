using AuthX.Api.Data;
using AuthX.Api.Models;
using Microsoft.AspNetCore.Mvc;

namespace AuthX.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
public class TicketsController : ControllerBase
{
    private readonly AppDbContext _context;

    public TicketsController(AppDbContext context)
    {
        _context = context;
    }

    [HttpPost]
    public IActionResult CreateTicket([FromHeader] string token, [FromBody] Ticket request)
    {
        var user = _context.Users.FirstOrDefault(u => u.SessionToken == token);

        if (user == null)
            return Unauthorized(new { message = "Invalid session" });

        var ticket = new Ticket
        {
            Title = request.Title,
            Description = request.Description,
            Severity = request.Severity,
            Status = "OPEN",
            OwnerId = user.Id
        };

        _context.Tickets.Add(ticket);
        _context.SaveChanges();

        AddAuditLog(user.Id, "CREATE_TICKET", "ticket", ticket.Id.ToString());

        return Ok(ticket);
    }

    [HttpGet]
    public IActionResult GetMyTickets([FromHeader] string token)
    {
        var user = _context.Users.FirstOrDefault(u => u.SessionToken == token);

        if (user == null)
            return Unauthorized(new { message = "Invalid session" });

        var tickets = _context.Tickets
            .Where(t => t.OwnerId == user.Id)
            .ToList();

        AddAuditLog(user.Id, "VIEW_TICKETS", "ticket", null);

        return Ok(tickets);
    }

    [HttpGet("{id}")]
    public IActionResult GetTicketById([FromHeader] string token, int id)
    {
        var user = _context.Users.FirstOrDefault(u => u.SessionToken == token);

        if (user == null)
            return Unauthorized(new { message = "Invalid session" });

        // v1: încă relativ ok, verifică ownership
        var ticket = _context.Tickets.FirstOrDefault(t => t.Id == id && t.OwnerId == user.Id);

        if (ticket == null)
            return NotFound(new { message = "Ticket not found" });

        AddAuditLog(user.Id, "VIEW_TICKET", "ticket", ticket.Id.ToString());

        return Ok(ticket);
    }

    [HttpGet("search")]
    public IActionResult SearchTickets([FromHeader] string token, [FromQuery] string q)
    {
        var user = _context.Users.FirstOrDefault(u => u.SessionToken == token);

        if (user == null)
            return Unauthorized(new { message = "Invalid session" });

        var tickets = _context.Tickets
            .Where(t => t.OwnerId == user.Id &&
                        (t.Title.Contains(q) || t.Description.Contains(q)))
            .ToList();

        AddAuditLog(user.Id, "SEARCH_TICKETS", "ticket", null);

        return Ok(tickets);
    }

    [HttpPut("{id}")]
    public IActionResult UpdateTicket([FromHeader] string token, int id, [FromBody] Ticket request)
    {
        var user = _context.Users.FirstOrDefault(u => u.SessionToken == token);

        if (user == null)
            return Unauthorized(new { message = "Invalid session" });

        var ticket = _context.Tickets.FirstOrDefault(t => t.Id == id);

        if (ticket == null)
            return NotFound(new { message = "Ticket not found" });

        if (user.Role != "MANAGER" && ticket.OwnerId != user.Id)
            return Forbid();

        ticket.Title = request.Title;
        ticket.Description = request.Description;
        ticket.Severity = request.Severity;
        ticket.Status = request.Status;
        ticket.UpdatedAt = DateTime.UtcNow;

        _context.SaveChanges();

        AddAuditLog(user.Id, "UPDATE_TICKET", "ticket", ticket.Id.ToString());

        return Ok(ticket);
    }

    [HttpDelete("{id}")]
    public IActionResult DeleteTicket([FromHeader] string token, int id)
    {
        var user = _context.Users.FirstOrDefault(u => u.SessionToken == token);

        if (user == null)
            return Unauthorized(new { message = "Invalid session" });

        var ticket = _context.Tickets.FirstOrDefault(t => t.Id == id);

        if (ticket == null)
            return NotFound(new { message = "Ticket not found" });

        if (user.Role != "MANAGER" && ticket.OwnerId != user.Id)
            return Forbid();

        _context.Tickets.Remove(ticket);
        _context.SaveChanges();

        AddAuditLog(user.Id, "DELETE_TICKET", "ticket", id.ToString());

        return Ok(new { message = "Ticket deleted" });
    }



    private void AddAuditLog(int? userId, string action, string resource, string? resourceId)
    {
        var log = new AuditLog
        {
            UserId = userId,
            Action = action,
            Resource = resource,
            ResourceId = resourceId,
            IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown"
        };

        _context.AuditLogs.Add(log);
        _context.SaveChanges();
    }
}