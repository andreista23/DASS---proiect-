using Microsoft.AspNetCore.Mvc;
using AuthX.Api.Data;
using AuthX.Api.Models;

namespace AuthX.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
public class AuthController : ControllerBase
{
    private readonly AppDbContext _context;

    public AuthController(AppDbContext context)
    {
        _context = context;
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

    [HttpPost("register")]
    public IActionResult Register([FromBody] User user)
    {
        _context.Users.Add(user);
        _context.SaveChanges();

        AddAuditLog(user.Id, "REGISTER", "auth", user.Id.ToString());

        return Ok(new { message = "User created" });
    }

    [HttpPost("login")]
    public IActionResult Login([FromBody] User request)
    {
        var user = _context.Users.FirstOrDefault(u => u.Email == request.Email);

        if (user == null)
        {
            AddAuditLog(null, "LOGIN_FAILED_USER_NOT_FOUND", "auth", request.Email);
            return NotFound(new { message = "User not found" });
        }

        if (user.Password != request.Password)
        {
            AddAuditLog(user.Id, "LOGIN_FAILED_WRONG_PASSWORD", "auth", user.Id.ToString());
            return Unauthorized(new { message = "Wrong password" });
        }

        user.SessionToken = $"token-{user.Id}";
        _context.SaveChanges();

        AddAuditLog(user.Id, "LOGIN_SUCCESS", "auth", user.Id.ToString());

        return Ok(new
        {
            message = "Login successful",
            token = user.SessionToken
        });
    }

    [HttpPost("forgot-password")]
    public IActionResult ForgotPassword([FromBody] ForgotPasswordRequest request)
    {
        var user = _context.Users.FirstOrDefault(u => u.Email == request.Email);

        if (user == null)
        {
            AddAuditLog(null, "FORGOT_PASSWORD_USER_NOT_FOUND", "auth", request.Email);
            return NotFound(new { message = "User not found" });
        }

        if (user.SecurityAnswer != request.SecurityAnswer)
        {
            AddAuditLog(user.Id, "FORGOT_PASSWORD_WRONG_SECURITY_ANSWER", "auth", user.Id.ToString());
            return Unauthorized(new { message = "Wrong security answer" });
        }

        var token = $"reset-{user.Id}";

        var resetToken = new PasswordResetToken
        {
            UserId = user.Id,
            Token = token,
            Used = false
        };

        _context.PasswordResetTokens.Add(resetToken);
        _context.SaveChanges();

        AddAuditLog(user.Id, "FORGOT_PASSWORD_TOKEN_GENERATED", "auth", user.Id.ToString());

        return Ok(new
        {
            message = "Reset token generated",
            token = token
        });
    }

    [HttpPost("reset-password")]
    public IActionResult ResetPassword([FromBody] ResetPasswordRequest request)
    {
        var resetToken = _context.PasswordResetTokens
            .FirstOrDefault(t => t.Token == request.Token);

        if (resetToken == null)
        {
            AddAuditLog(null, "RESET_PASSWORD_INVALID_TOKEN", "auth", request.Token);
            return BadRequest(new { message = "Invalid token" });
        }

        var user = _context.Users.FirstOrDefault(u => u.Id == resetToken.UserId);

        if (user == null)
        {
            AddAuditLog(resetToken.UserId, "RESET_PASSWORD_USER_NOT_FOUND", "auth", resetToken.UserId.ToString());
            return BadRequest(new { message = "User not found" });
        }

        user.Password = request.NewPassword;
        _context.SaveChanges();

        AddAuditLog(user.Id, "RESET_PASSWORD_SUCCESS", "auth", user.Id.ToString());

        return Ok(new { message = "Password reset successful" });
    }

    [HttpGet("profile")]
    public IActionResult GetProfile([FromHeader] string token)
    {
        var user = _context.Users.FirstOrDefault(u => u.SessionToken == token);

        if (user == null)
        {
            AddAuditLog(null, "PROFILE_INVALID_SESSION", "auth", token);
            return Unauthorized(new { message = "Invalid session" });
        }

        AddAuditLog(user.Id, "PROFILE_VIEW", "auth", user.Id.ToString());

        return Ok(new
        {
            email = user.Email,
            role = user.Role
        });
    }

    [HttpPost("logout")]
    public IActionResult Logout([FromHeader] string token)
    {
        var user = _context.Users.FirstOrDefault(u => u.SessionToken == token);

        if (user == null)
        {
            AddAuditLog(null, "LOGOUT_INVALID_SESSION", "auth", token);
            return Unauthorized(new { message = "Invalid session" });
        }

        user.SessionToken = null;
        _context.SaveChanges();

        AddAuditLog(user.Id, "LOGOUT", "auth", user.Id.ToString());

        return Ok(new { message = "Logged out" });
    }
}

public class ForgotPasswordRequest
{
    public string Email { get; set; } = string.Empty;
    public string SecurityAnswer { get; set; } = string.Empty;
}

public class ResetPasswordRequest
{
    public string Token { get; set; } = string.Empty;
    public string NewPassword { get; set; } = string.Empty;
}