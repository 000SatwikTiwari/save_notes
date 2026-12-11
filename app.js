require("dotenv").config();

const mongoose = require("mongoose");
const express = require("express");
const nodemailer = require("nodemailer");
const crypto = require("crypto");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const app = express();
const cookieParser = require("cookie-parser");
const { Resend } = require("resend");
const path = require("path");
const cors = require("cors");
app.use(express.json());
app.use(cookieParser());

// ---- CORS: lets a frontend hosted on another origin call this API ----
// Add more origins on Render via env var ALLOWED_ORIGINS (comma separated),
// e.g. ALLOWED_ORIGINS=https://my-site.netlify.app
const allowedOrigins = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5500",   // VS Code Live Server
    "http://127.0.0.1:5500",
    "http://localhost:5173",   // Vite
    ...(process.env.ALLOWED_ORIGINS || "").split(",").map(s => s.trim()).filter(Boolean)
];
app.use(cors({
    origin: (origin, cb) => cb(null, !origin || allowedOrigins.includes(origin)),
    credentials: true
}));

// Cookie settings: cross-site frontends need SameSite=None + Secure (HTTPS)
const isProd = process.env.NODE_ENV === "production";
const refreshCookieOptions = {
    httpOnly: true,
    secure: isProd,
    sameSite: isProd ? "none" : "lax"
};

// Serve the frontend (public/index.html) from this same server.
// Same origin => no CORS problems, and the refresh-token cookie works.
app.use(express.static(path.join(__dirname, "public")));

// Temporary pending users
const pendingUsers = new Map();
// Resend API
const resend = new Resend(process.env.RESEND_API_KEY);

//usefull schemas in mongo:

const register=new mongoose.Schema({
    email:{
        type: String,
        required: true,
        unique: true,
        trim: true,
        match: /^[^\s@]+@[^\s@]+\.[^\s@]+$/
    }, 
    password: {
        type: String,
        required: true,
        minlength: 6
    },
    verified: {
        type: Boolean,
        default: false
    }
})
const user=new mongoose.model("user",register );
const notes=new mongoose.Schema({
    userId: {
            type: mongoose.Schema.Types.ObjectId,
            ref: "user",
            required: true
        },
    content: {
        type: String,
        required: true
    }
})
const data=new mongoose.model("data",notes );


//usefuklfun
function generateOTP() {
    return crypto.randomInt(100000, 1000000).toString();
}

// Gmail Transporter
const transporter = nodemailer.createTransport({
    service: "gmail",
    auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS
    }
});

// Send OTP
// Send OTP using Resend API
async function sendOTP(email, otp) {

    const { data, error } = await resend.emails.send({
        from: "Student App <onboarding@resend.dev>",
        to: [email],
        subject: "Email Verification OTP",
        text: `Your OTP is ${otp}. It is valid for 5 minutes.`
    });

    if (error) {
        console.log("Resend error:", error);
        throw new Error("OTP sending failed");
    }

    console.log("OTP sent successfully:", data.id);
}

// SERVER START
// SERVER START
async function serveron() {
    try {
        await mongoose.connect(process.env.MONGODB_URI);

        console.log("MongoDB connected");

        const PORT = process.env.PORT || 3000;

        app.listen(PORT, () => {
            console.log(`Server running on port ${PORT}`);
        });

    }
    catch (e) {
        console.log("Server startup error:", e);
        process.exit(1);
    }
}


// AUTH MIDDLEWARE
function authMiddleware(req, res, next) {
    try {

        // 1. Authorization header se token lena
        const authHeader = req.headers.authorization;

        if (!authHeader || !authHeader.startsWith("Bearer ")) {
            return res.status(401).json({
                message: "Please login first"
            });
        }

        // 2. Bearer ke baad wala token extract karna
        const token = authHeader.split(" ")[1];

        // 3. Token verify karna
        const decoded = jwt.verify(token, process.env.JWT_SECRET);

        // 4. User ki information request mein store karna
        req.user = decoded;

        // 5. Next route execute karna
        next();

    }
    catch (err) {
        return res.status(401).json({
            message: "Invalid or expired token"
        });
    }
}

/// routes

//register

app.post("/register", async(req,res)=>{
 
    try{
        const email=req.body.email;
        const password=req.body.password;

        if(!email){
            return res.status(400).json({
                message:"Enter email"
            })
        }
        if(!password){
            return res.status(400).json({
                message:"Enter password"
            })
        }

        const existingUser = await user.findOne({ email });

        if (existingUser) {
            return res.status(400).json({
                message: "Email already registered"
            });
        }
        // Hash password
        const hashedPassword = await bcrypt.hash(password, 10);
        const otp = generateOTP();
         pendingUsers.set(otp, {
            email: email,
            passwordHash: hashedPassword,
            expiresAt: Date.now() + 5 * 60 * 1000
        });

        await sendOTP(email, otp);

        res.status(200).json({
            message: "OTP sent successfully"
        });
        

    }
    catch (e) {
        console.log(e);

        res.status(500).json({
            message: "Registration failed"
        });
    }
});

// VERIFY EMAIL ROUTE
app.post("/verify-email/:OTP", async (req, res) => {
    try {
        const newotp = req.params.OTP;

        // Get pending user
        const userData = pendingUsers.get(newotp);

        if (!userData) {
            return res.status(400).json({
                message: "Wrong OTP"
            });
        }

        // Check expiry
        if (Date.now() > userData.expiresAt) {
            pendingUsers.delete(newotp);

            return res.status(400).json({
                message: "OTP expired"
            });
        }

        // Save verified user
        const newUser = await user.create({
            email: userData.email,
            password: userData.passwordHash,
            verified: true
        });

        // Delete temporary data
        pendingUsers.delete(newotp);

        res.status(200).json({
            message: "Email verified and user registered successfully"
        });

    }
    catch (e) {
        console.log(e);

        res.status(500).json({
            message: "Server error"
        });
    }
});

//login

app.post("/login", async(req,res)=>{
    try{
     const email=req.body.email
     const password=req.body.password

      // 1. Check required fields
        if (!email || !password) {
            return res.status(400).json({
                message: "Email and password required"
            });
        }

        // 2. Find user in database
        const u = await user.findOne({
            email: email.trim()
        });

        if (!u) {
            return res.status(401).json({
                message: "Invalid email or password"
            });
        }

        // 3. Check email verification
        if (!u.verified) {
            return res.status(403).json({
                message: "Please verify your email first"
            });
        }

         const isMatch = await bcrypt.compare(
                    password,
                    u.password
                );

         if (!isMatch) {
            return res.status(401).json({
                message: "Wrong password !!"
            });
        } 
        
         // 5. Generate ACCESS TOKEN (15 minutes)
                const accessToken = jwt.sign(
                    {
                        userId: u._id
                    },
                    process.env.JWT_SECRET,
                    {
                        expiresIn: "15m"
                    }
                );
                 // 6. Generate REFRESH TOKEN (7 days)
                        const refreshToken = jwt.sign(
                            {
                                userId: u._id
                            },
                            process.env.JWT_REFRESH_SECRET,
                            {
                                expiresIn: "7d"
                            }
                        );

                        // 7. Store refresh token in HTTP-only cookie
        res.cookie("refreshToken", refreshToken, {
            ...refreshCookieOptions,
            maxAge: 7 * 24 * 60 * 60 * 1000
        });

        // 8. Send access token to frontend
        res.status(200).json({
            message: "Login successful",
            accessToken: accessToken
        });
                
        
    }
    catch(e){

        console.log(e);

        res.status(500).json({
            message: "Login failed"
        });

    }
})

app.post("/refresh-token", async (req, res) => {
    try {

        // 1. Get refresh token from cookie
        const refreshToken = req.cookies.refreshToken;

        if (!refreshToken) {
            return res.status(401).json({
                message: "Refresh token missing !! Login again"
            });
        }

        // 2. Verify refresh token
        const decoded = jwt.verify(
            refreshToken,
            process.env.JWT_REFRESH_SECRET
        );

        // 3. Generate new access token
        const newAccessToken = jwt.sign(
            {
                userId: decoded.userId
            },
            process.env.JWT_SECRET,
            {
                expiresIn: "15m"
            }
        );

        // 4. Send new access token
        res.status(200).json({
            message: "New access token generated",
            accessToken: newAccessToken
        });

    }
    catch (e) {

        console.log(e);

        res.status(401).json({
            message: "Refresh token expired or invalid. Login again."
        });

    }
});
// LOGOUT ROUTE

app.post("/logout", async (req, res) => {

    // Clear refresh token cookie
    res.clearCookie("refreshToken", refreshCookieOptions);

    res.status(200).json({
        message: "Logout successful"
    });
});

//save notes

app.post("/add", authMiddleware, async (req, res) => {

    try {

        // User se post content lena
        const { content } = req.body;

        // Check content
        if (!content || !content.trim()) {
            return res.status(400).json({
                message: "Write something"
            });
        }

        // MongoDB mein notes create karna
        const newNotes = await data.create({

            userId: req.user.userId,
            content: content

        });

        res.status(201).json({
            message: "Notes created successfully",
            post: newNotes
        });

    }
    catch (err) {

        res.status(500).json({
            message: err.message
        });

    }

});

//GET MY Notes
app.get("/mynotes", authMiddleware, async (req, res) => {
    try {
        const userId = req.user.userId;

        console.log("JWT User ID:", userId);

        const posts = await data.find({
            userId: userId
        });

        console.log("Fetched Notes:", posts);

        return res.status(200).json({
            message: "Notes fetched successfully",
            count: posts.length,
            posts: posts
        });

    } catch (err) {
        console.log("Fetch error:", err);

        return res.status(500).json({
            message: err.message
        });
    }
});

//edit-notes
app.put("/edit/:id", authMiddleware, async (req, res) => {
    try {
        const notes_id = req.params.id;
        const { content } = req.body;

        if (!content || !content.trim()) {
            return res.status(400).json({ message: "Write something" });
        }

        const updatedNote = await data.findOneAndUpdate(
            {
                _id: notes_id,
                userId: req.user.userId
            },
            {
                content: content
            },
            {
                new: true,
                runValidators: true
            }
        );

        if (!updatedNote) {
            return res.status(404).json({ message: "Note not found" });
        }

        res.status(200).json({
            message: "Note updated successfully",
            note: updatedNote
        });

    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

app.delete("/delete/:id", authMiddleware, async (req, res) => {
    try {
        const notes_id = req.params.id;

        const deletedNote = await data.findOneAndDelete({
            _id: notes_id,
            userId: req.user.userId
        });

        if (!deletedNote) {
            return res.status(404).json({
                message: "Note not found"
            });
        }

        res.status(200).json({
            message: "Note deleted successfully",
            note: deletedNote
        });

    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});


  
serveron();
