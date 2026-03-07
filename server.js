const path = require("path");
const express = require("express");
const dotenv = require("dotenv");
const morgan = require("morgan");
const colors = require("colors");
const connectDB = require("./config/db");
const cookieParser = require("cookie-parser");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bodyParser = require("body-parser");
const cors = require("cors");
const errorHandler = require("./middleware/errorHandler");
const app = express();

// Load environment variables
dotenv.config({ path: "./config/config.env" });

// Connect to the database
connectDB();

// Rate limiting
const apiRateLimitWindowMs = Number(process.env.API_RATE_LIMIT_WINDOW_MS) || 15 * 60 * 1000;
const apiRateLimitMax =
  Number(process.env.API_RATE_LIMIT_MAX) ||
  (process.env.NODE_ENV === "production" ? 600 : 3000);

const limiter = rateLimit({
  windowMs: apiRateLimitWindowMs,
  max: apiRateLimitMax,
  message: "Too many requests from this IP, please try again later.",
  standardHeaders: true, // Return rate limit info in the `RateLimit-*` headers
  legacyHeaders: false, // Disable the `X-RateLimit-*` headers
  // Limit only API routes; don't throttle static images.
  skip: (req) => !req.path.startsWith("/api/"),
});

// Rate limiter for auth routes (stricter)
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5, // Limit each IP to 5 login attempts per windowMs
  message: "Too many login attempts, please try again after 15 minutes.",
  skipSuccessfulRequests: true, // Don't count successful requests
});

// Middleware
app.use(express.json());
app.use(morgan("dev")); // Logging middleware
app.use(cookieParser()); // Cookie parser middleware

// Custom security middleware (compatible with Express v5)
app.use((req, res, next) => {
  // Fields that should not be sanitized (emails, URLs, etc.)
  const skipFields = [
    "email",
    "username",
    "password",
  ];

  const sanitize = (obj) => {
    if (Array.isArray(obj)) {
      return obj.map((item) => sanitize(item));
    }

    if (!obj || typeof obj !== "object") {
      return obj;
    }

    for (const key of Object.keys(obj)) {
      // Block NoSQL operator/path injection keys.
      if (key.startsWith("$") || key.includes(".")) {
        delete obj[key];
        continue;
      }

      if (skipFields.includes(key)) {
        continue;
      }

      if (typeof obj[key] === "string") {
        // Prevent XSS attacks in text fields.
        if (!obj[key].includes("@") && !obj[key].startsWith("http")) {
          obj[key] = obj[key].replace(/</g, "&lt;").replace(/>/g, "&gt;");
        }
      } else if (typeof obj[key] === "object") {
        obj[key] = sanitize(obj[key]);
      }
    }

    return obj;
  };

  if (req.body) req.body = sanitize(req.body);
  // Note: req.params and req.query are read-only in Express v5, so we skip them

  next();
});

app.use(helmet()); // Security middleware
app.use(bodyParser.urlencoded({ extended: true })); // Parse URL-encoded bodies

// Configure CORS
const corsOptions = {
  origin: function (origin, callback) {
    const allowedOrigins = process.env.CORS_ORIGIN
      ? process.env.CORS_ORIGIN.split(",").map(o => o.trim())
      : [];
    // Allow requests with no origin (mobile apps, Postman, etc.)
    if (!origin || allowedOrigins.indexOf(origin) !== -1) {
      callback(null, true);
    } else {
      callback(new Error("Not allowed by CORS"));
    }
  },
  credentials: true, // Allow cookies
  optionsSuccessStatus: 200,
};
app.use(cors(corsOptions)); // Enable CORS with options

app.use(limiter); // Apply rate limiting to all requests
app.use(express.static(path.join(__dirname, "public"))); // Serve static files


const userRoutes = require("./routes/user_route");
app.use("/api/users/login", authLimiter);
app.use("/api/users", userRoutes);


// Error handling middleware
app.use(errorHandler);

// Start the server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(
    `Server running in ${process.env.NODE_ENV} mode on port ${PORT}`.green.bold
      .underline
  );
});
