using Microsoft.AspNetCore.Mvc;
using AuthX.Api.Data;
using AuthX.Api.Models;
using BCrypt.Net;
using System.Security.Cryptography;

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

    private string GenerateSecureToken()
    {
        return Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    }

    private bool IsWeakPassword(string password)
{
    if (string.IsNullOrWhiteSpace(password))
        return true;

    if (password.Length < 8)
        return true;

    if (!password.Any(char.IsUpper))
        return true;

    if (!password.Any(char.IsLower))
        return true;

    if (!password.Any(char.IsDigit))
        return true;

    if (!password.Any(ch => !char.IsLetterOrDigit(ch)))
        return true;

    return false;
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
        if (IsWeakPassword(user.Password))
        {
            return BadRequest(new
            {
                message = "Password must have at least 8 characters, uppercase, lowercase, digit and special character"
            });
    }
        user.Password = BCrypt.Net.BCrypt.HashPassword(user.Password);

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
            AddAuditLog(null, "LOGIN_FAILED", "auth", request.Email);
            return Unauthorized(new { message = "Invalid credentials" });
        }

        if (user.LockoutUntil != null && user.LockoutUntil > DateTime.UtcNow)
        {
            AddAuditLog(user.Id, "LOGIN_BLOCKED", "auth", user.Id.ToString());
            return StatusCode(429, new { message = "Too many failed attempts. Try again later." });
        }

        if (!BCrypt.Net.BCrypt.Verify(request.Password, user.Password))
        {
            user.FailedLoginAttempts++;

            if (user.FailedLoginAttempts >= 5)
            {
                user.LockoutUntil = DateTime.UtcNow.AddMinutes(1);
                AddAuditLog(user.Id, "LOGIN_LOCKED", "auth", user.Id.ToString());
            }
            else
            {
                AddAuditLog(user.Id, "LOGIN_FAILED", "auth", user.Id.ToString());
            }

            _context.SaveChanges();

            return Unauthorized(new { message = "Invalid credentials" });
        }

        user.FailedLoginAttempts = 0;
        user.LockoutUntil = null;

        // v2 secure: token random, nepredictibil
        user.SessionToken = GenerateSecureToken();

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

        if (user == null || user.SecurityAnswer != request.SecurityAnswer)
        {
            AddAuditLog(null, "FORGOT_PASSWORD_FAILED", "auth", request.Email);

            return Ok(new
            {
                message = "If the account exists, a reset token was generated"
            });
        }

        var token = GenerateSecureToken();

        var resetToken = new PasswordResetToken
        {
            UserId = user.Id,
            Token = token,
            Used = false,
            CreatedAt = DateTime.UtcNow,
            ExpiresAt = DateTime.UtcNow.AddMinutes(10)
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
            AddAuditLog(null, "RESET_PASSWORD_INVALID_TOKEN", "auth", "invalid-token");
            return BadRequest(new { message = "Invalid or expired token" });
        }

        if (resetToken.Used || resetToken.ExpiresAt < DateTime.UtcNow)
        {
            AddAuditLog(resetToken.UserId, "RESET_PASSWORD_EXPIRED_OR_USED_TOKEN", "auth", resetToken.UserId.ToString());
            return BadRequest(new { message = "Invalid or expired token" });
        }

        if (IsWeakPassword(request.NewPassword))
        {
            AddAuditLog(resetToken.UserId, "RESET_PASSWORD_WEAK_PASSWORD", "auth", resetToken.UserId.ToString());

            return BadRequest(new
            {
                message = "Password must have at least 8 characters, uppercase, lowercase, digit and special character"
            });
        }

        var user = _context.Users.FirstOrDefault(u => u.Id == resetToken.UserId);

        if (user == null)
        {
            AddAuditLog(resetToken.UserId, "RESET_PASSWORD_USER_NOT_FOUND", "auth", resetToken.UserId.ToString());
            return BadRequest(new { message = "Invalid or expired token" });
        }

        user.Password = BCrypt.Net.BCrypt.HashPassword(request.NewPassword);

        resetToken.Used = true;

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