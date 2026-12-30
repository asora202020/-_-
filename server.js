
const express = require("express");
const helmet = require("helmet");
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const session = require("express-session");
const { rateLimit } = require("express-rate-limit");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
require("dotenv").config();

const app = express();

// ===============================
// UPLOADS
// ===============================

const uploadsDir = path.join(__dirname, "uploads");
fs.mkdirSync(uploadsDir, { recursive: true });

app.use(helmet({
    contentSecurityPolicy: false
}));

app.use(express.json({ limit: "1mb" }));

app.use("/uploads", express.static(uploadsDir));

// ===============================
// DATABASE
// ===============================

const db = new Database(path.join(__dirname, "store.db"));
db.pragma("journal_mode = WAL");

db.exec(`
    CREATE TABLE IF NOT EXISTS products (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        description TEXT,
        price REAL NOT NULL,
        old_price REAL,
        stock INTEGER DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS orders (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        customer_name TEXT NOT NULL,
        phone TEXT NOT NULL,
        address TEXT NOT NULL,
        total REAL NOT NULL,
        status TEXT DEFAULT 'Pending',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        email TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL,
        role TEXT DEFAULT 'customer',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
`);

// Add missing columns safely
function ensureColumn(table, column, definition) {
    const columns = db.prepare(
        `PRAGMA table_info(${table})`
    ).all();

    if (!columns.some(item => item.name === column)) {
        db.exec(
            `ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`
        );
    }
}

ensureColumn("products", "image", "TEXT");

ensureColumn("orders", "user_id", "INTEGER");
ensureColumn("orders", "governorate", "TEXT");
ensureColumn("orders", "area", "TEXT");
ensureColumn("orders", "notes", "TEXT");

// Order items preserve product details at purchase time
db.exec(`
    CREATE TABLE IF NOT EXISTS order_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        order_id INTEGER NOT NULL,
        product_id INTEGER,
        product_name TEXT NOT NULL,
        unit_price REAL NOT NULL,
        quantity INTEGER NOT NULL,
        line_total REAL NOT NULL,
        product_image TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_order_items_order_id
    ON order_items(order_id);

    CREATE INDEX IF NOT EXISTS idx_order_items_product_id
    ON order_items(product_id);
`);

// ===============================
// SESSION
// ===============================
const SQLiteSessionStore = class extends session.Store {
    constructor(db) {
        super();
        this.db = db;

        this.db.exec(`
            CREATE TABLE IF NOT EXISTS sessions (
                sid TEXT PRIMARY KEY,
                sess TEXT NOT NULL,
                expire INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS sessions_expire_idx
            ON sessions(expire);
        `);
    }

    get(sid, callback) {
        try {
            const row = this.db.prepare(
                "SELECT sess, expire FROM sessions WHERE sid = ?"
            ).get(sid);

            if (!row || row.expire <= Date.now()) {
                this.destroy(sid, () => {});
                return callback(null, null);
            }

            callback(null, JSON.parse(row.sess));
        } catch (err) {
            callback(err);
        }
    }

    set(sid, sess, callback = () => {}) {
        try {
            const expire = sess.cookie.expires
                ? new Date(sess.cookie.expires).getTime()
                : Date.now() + (sess.cookie.maxAge || 86400000);

            this.db.prepare(`
                INSERT OR REPLACE INTO sessions (sid, sess, expire)
                VALUES (?, ?, ?)
            `).run(sid, JSON.stringify(sess), expire);

            callback(null);
        } catch (err) {
            callback(err);
        }
    }

    destroy(sid, callback = () => {}) {
        try {
            this.db.prepare(
                "DELETE FROM sessions WHERE sid = ?"
            ).run(sid);

            callback(null);
        } catch (err) {
            callback(err);
        }
    }

    touch(sid, sess, callback = () => {}) {
        this.set(sid, sess, callback);
    }
};

const sessionStore = new SQLiteSessionStore(db);

app.use(session({
    name: "ecoway.sid",
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        sameSite: "lax",
        secure: false,
        maxAge: 1000 * 60 * 60 * 24
    }
}));
app.use(session({
    store: sessionStore,
    name: "ecoway.sid",
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        sameSite: "lax",
        secure: false,
        maxAge: 1000 * 60 * 60 * 24
    }
}));

// ===============================
// RATE LIMITERS
// ===============================

const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: "draft-8",
    legacyHeaders: false
});

const orderLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    limit: 10,
    standardHeaders: "draft-8",
    legacyHeaders: false
});

// ===============================
// IMAGE UPLOAD
// ===============================

const storage = multer.diskStorage({
    destination: (req, file, callback) => {
        callback(null, uploadsDir);
    },

    filename: (req, file, callback) => {
        const extension = path.extname(file.originalname).toLowerCase();
        callback(null, crypto.randomUUID() + extension);
    }
});

const upload = multer({
    storage,

    limits: {
        fileSize: 5 * 1024 * 1024
    },

    fileFilter: (req, file, callback) => {
        const allowedTypes = [
            "image/jpeg",
            "image/png",
            "image/webp",
            "image/gif"
        ];

        if (!allowedTypes.includes(file.mimetype)) {
            return callback(new Error("نوع الصورة غير مدعوم."));
        }

        callback(null, true);
    }
});

function deleteImage(imagePath) {
    if (!imagePath || typeof imagePath !== "string") return;

    const filename = path.basename(imagePath);
    const fullPath = path.join(uploadsDir, filename);

    if (fs.existsSync(fullPath)) {
        fs.unlinkSync(fullPath);
    }
}

// ===============================
// AUTHENTICATION
// ===============================

function requireLogin(req, res, next) {
    if (!req.session.userId) {
        return res.status(401).json({
            success: false,
            message: "Please log in first."
        });
    }

    next();
}

function requireOwner(req, res, next) {
    if (!req.session.userId) {
        return res.status(401).json({
            success: false,
            message: "Login required."
        });
    }

    const user = db.prepare(
        "SELECT id, role FROM users WHERE id = ?"
    ).get(req.session.userId);

    if (!user || user.role !== "owner") {
        return res.status(403).json({
            success: false,
            message: "Owner access denied."
        });
    }

    next();
}

// ===============================
// HOMEPAGE
// ===============================

app.get("/", (req, res) => {
    res.sendFile(path.join(__dirname, "Ecoway.html"));
});

app.get("/api/test-db", (req, res) => {
    res.json({
        success: true,
        message: "Database connected successfully!"
    });
});

// ===============================
// PUBLIC PRODUCTS
// ===============================

app.get("/api/products", (req, res) => {
    const products = db.prepare(
        "SELECT * FROM products ORDER BY id DESC"
    ).all();

    res.json(products);
});

// ===============================
// SIGN UP
// ===============================

app.post("/api/signup", authLimiter, async (req, res) => {
    try {
        const { username, email, password } = req.body;

        if (
            typeof username !== "string" ||
            typeof email !== "string" ||
            typeof password !== "string"
        ) {
            return res.status(400).json({
                success: false,
                message: "Invalid information."
            });
        }

        const cleanUsername = username.trim();
        const cleanEmail = email.trim().toLowerCase();

        if (
            cleanUsername.length < 3 ||
            cleanUsername.length > 30 ||
            !/^[a-zA-Z0-9_]+$/.test(cleanUsername)
        ) {
            return res.status(400).json({
                success: false,
                message: "Invalid username."
            });
        }

        if (
            cleanEmail.length > 254 ||
            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)
        ) {
            return res.status(400).json({
                success: false,
                message: "Invalid email."
            });
        }

        if (password.length < 8 || password.length > 72) {
            return res.status(400).json({
                success: false,
                message: "Password must be 8-72 characters."
            });
        }

        const existingUser = db.prepare(
            "SELECT id FROM users WHERE username = ? OR email = ?"
        ).get(cleanUsername, cleanEmail);

        if (existingUser) {
            return res.status(409).json({
                success: false,
                message: "Username or email already exists."
            });
        }

        const hashedPassword = await bcrypt.hash(password, 12);

        const result = db.prepare(`
            INSERT INTO users (username, email, password, role)
            VALUES (?, ?, ?, 'customer')
        `).run(cleanUsername, cleanEmail, hashedPassword);

        req.session.userId = Number(result.lastInsertRowid);

        res.status(201).json({
            success: true,
            message: "Account created successfully!",
            user: {
                id: Number(result.lastInsertRowid),
                username: cleanUsername,
                email: cleanEmail,
                role: "customer"
            }
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            success: false,
            message: "Could not create account."
        });
    }
});

// ===============================
// LOG IN
// ===============================

app.post("/api/login", authLimiter, async (req, res) => {
    try {
        const { email, password } = req.body;

        if (
            typeof email !== "string" ||
            typeof password !== "string"
        ) {
            return res.status(400).json({
                success: false,
                message: "Invalid email or password."
            });
        }

        const cleanEmail = email.trim().toLowerCase();

        const user = db.prepare(
            "SELECT * FROM users WHERE email = ?"
        ).get(cleanEmail);

        if (!user || !(await bcrypt.compare(password, user.password))) {
            return res.status(401).json({
                success: false,
                message: "Invalid email or password."
            });
        }

        req.session.regenerate((error) => {
            if (error) {
                return res.status(500).json({
                    success: false,
                    message: "Login failed."
                });
            }

            req.session.userId = user.id;

            res.json({
                success: true,
                message: "Logged in successfully!",
                user: {
                    id: user.id,
                    username: user.username,
                    email: user.email,
                    role: user.role
                }
            });
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            success: false,
            message: "Login failed."
        });
    }
});

// ===============================
// CURRENT ACCOUNT
// ===============================

app.get("/api/me", requireLogin, (req, res) => {
    const user = db.prepare(`
        SELECT id, username, email, role
        FROM users WHERE id = ?
    `).get(req.session.userId);

    if (!user) {
        return req.session.destroy(() => {
            res.status(401).json({
                success: false,
                message: "Account not found."
            });
        });
    }

    res.json({ success: true, user });
});

// ===============================
// LOG OUT
// ===============================

app.post("/api/logout", (req, res) => {
    req.session.destroy((error) => {
        if (error) {
            return res.status(500).json({
                success: false,
                message: "Logout failed."
            });
        }

        res.clearCookie("ecoway.sid");

        res.json({
            success: true,
            message: "Logged out successfully."
        });
    });
});

// ===============================
// CREATE CUSTOMER ORDER
// ===============================

app.post("/api/orders", orderLimiter, (req, res) => {
    try {
        const {
            customer_name,
            phone,
            governorate,
            area,
            address,
            notes,
            items
        } = req.body;

        // Validate customer information
        if (
            typeof customer_name !== "string" ||
            typeof phone !== "string" ||
            typeof governorate !== "string" ||
            typeof area !== "string" ||
            typeof address !== "string" ||
            (notes !== undefined && typeof notes !== "string")
        ) {
            return res.status(400).json({
                success: false,
                message: "Invalid customer information."
            });
        }

        const cleanName = customer_name.trim();
        const cleanPhone = phone.trim();
        const cleanGovernorate = governorate.trim();
        const cleanArea = area.trim();
        const cleanAddress = address.trim();
        const cleanNotes = (notes || "").trim();

        if (
            cleanName.length < 2 ||
            cleanName.length > 120 ||
            cleanPhone.length < 7 ||
            cleanPhone.length > 20 ||
            !/^[0-9+\s()-]+$/.test(cleanPhone) ||
            cleanGovernorate.length < 2 ||
            cleanGovernorate.length > 100 ||
            cleanArea.length < 2 ||
            cleanArea.length > 100 ||
            cleanAddress.length < 5 ||
            cleanAddress.length > 500 ||
            cleanNotes.length > 500
        ) {
            return res.status(400).json({
                success: false,
                message: "Please check your order information."
            });
        }

        if (
            !Array.isArray(items) ||
            items.length < 1 ||
            items.length > 50
        ) {
            return res.status(400).json({
                success: false,
                message: "Your cart is empty or invalid."
            });
        }

        // Combine duplicate product IDs
        const quantities = new Map();

        for (const item of items) {
            const productId = Number(item.productId);
            const quantity = Number(item.quantity);

            if (
                !Number.isInteger(productId) ||
                productId < 1 ||
                !Number.isInteger(quantity) ||
                quantity < 1 ||
                quantity > 99
            ) {
                return res.status(400).json({
                    success: false,
                    message: "Invalid product or quantity."
                });
            }

            const newQuantity =
                (quantities.get(productId) || 0) + quantity;

            if (newQuantity > 99) {
                return res.status(400).json({
                    success: false,
                    message: "Maximum quantity per product is 99."
                });
            }

            quantities.set(productId, newQuantity);
        }

        const createOrder = db.transaction(() => {
            const orderItems = [];
            let totalCents = 0;

            for (const [productId, quantity] of quantities) {
                const product = db.prepare(
                    "SELECT * FROM products WHERE id = ?"
                ).get(productId);

                if (!product) {
                    throw new Error(`PRODUCT_NOT_FOUND:${productId}`);
                }

                if (product.stock < quantity) {
                    throw new Error(`INSUFFICIENT_STOCK:${product.name}`);
                }

                const unitPriceCents = Math.round(
                    Number(product.price) * 100
                );

                const lineTotalCents = unitPriceCents * quantity;

                totalCents += lineTotalCents;

                orderItems.push({
                    product,
                    quantity,
                    unitPrice: unitPriceCents / 100,
                    lineTotal: lineTotalCents / 100
                });
            }

            const total = totalCents / 100;

            const orderResult = db.prepare(`
                INSERT INTO orders (
                    customer_name,
                    phone,
                    address,
                    total,
                    status,
                    user_id,
                    governorate,
                    area,
                    notes
                )
                VALUES (?, ?, ?, ?, 'Pending', ?, ?, ?, ?)
            `).run(
                cleanName,
                cleanPhone,
                cleanAddress,
                total,
                req.session.userId || null,
                cleanGovernorate,
                cleanArea,
                cleanNotes
            );

            const orderId = Number(orderResult.lastInsertRowid);

            const insertItem = db.prepare(`
                INSERT INTO order_items (
                    order_id,
                    product_id,
                    product_name,
                    unit_price,
                    quantity,
                    line_total,
                    product_image
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            `);

            const updateStock = db.prepare(`
                UPDATE products
                SET stock = stock - ?
                WHERE id = ? AND stock >= ?
            `);

            for (const item of orderItems) {
                insertItem.run(
                    orderId,
                    item.product.id,
                    item.product.name,
                    item.unitPrice,
                    item.quantity,
                    item.lineTotal,
                    item.product.image || null
                );

                const stockResult = updateStock.run(
                    item.quantity,
                    item.product.id,
                    item.quantity
                );

                if (stockResult.changes !== 1) {
                    throw new Error(
                        `INSUFFICIENT_STOCK:${item.product.name}`
                    );
                }
            }

            return { orderId, total };
        });

        const result = createOrder();

        res.status(201).json({
            success: true,
            message: "Your order has been placed successfully.",
            orderId: result.orderId,
            total: result.total
        });

    } catch (error) {
        console.error("Order error:", error.message);

        if (error.message.startsWith("PRODUCT_NOT_FOUND:")) {
            return res.status(404).json({
                success: false,
                message: "One of the products is no longer available."
            });
        }

        if (error.message.startsWith("INSUFFICIENT_STOCK:")) {
            return res.status(409).json({
                success: false,
                message: "Insufficient stock for: " +
                    error.message.split(":")[1]
            });
        }

        res.status(500).json({
            success: false,
            message: "Could not place your order."
        });
    }
});

// ===============================
// OWNER API
// ===============================

// Dashboard summary
app.get("/api/owner/dashboard", requireOwner, (req, res) => {
    const products = db.prepare(
        "SELECT COUNT(*) AS count FROM products"
    ).get().count;

    const orders = db.prepare(
        "SELECT COUNT(*) AS count FROM orders"
    ).get().count;

    const pending = db.prepare(
        "SELECT COUNT(*) AS count FROM orders WHERE status = 'Pending'"
    ).get().count;

    res.json({
        success: true,
        summary: {
            products,
            orders,
            pending
        }
    });
});

// View all orders with their items
app.get("/api/owner/orders", requireOwner, (req, res) => {
    const orders = db.prepare(
        "SELECT * FROM orders ORDER BY id DESC"
    ).all();

    const getItems = db.prepare(`
        SELECT
            product_id,
            product_name,
            unit_price,
            quantity,
            line_total,
            product_image
        FROM order_items
        WHERE order_id = ?
    `);

    const detailedOrders = orders.map(order => ({
        ...order,
        items: getItems.all(order.id)
    }));

    res.json({
        success: true,
        orders: detailedOrders
    });
});

// Update order status and inventory
app.patch(
    "/api/owner/orders/:id/status",
    requireOwner,
    (req, res) => {
        try {
            const id = Number(req.params.id);
            const { status } = req.body;

            const allowedStatuses = [
                "Pending",
                "Confirmed",
                "Processing",
                "Delivered",
                "Cancelled"
            ];

            if (!Number.isInteger(id) || id < 1) {
                return res.status(400).json({
                    success: false,
                    message: "Invalid order ID."
                });
            }

            if (!allowedStatuses.includes(status)) {
                return res.status(400).json({
                    success: false,
                    message: "Invalid order status."
                });
            }

            const updateOrder = db.transaction(() => {
                const order = db.prepare(
                    "SELECT * FROM orders WHERE id = ?"
                ).get(id);

                if (!order) {
                    throw new Error("ORDER_NOT_FOUND");
                }

                if (order.status === status) {
                    return;
                }

                const items = db.prepare(
                    "SELECT * FROM order_items WHERE order_id = ?"
                ).all(id);

                // Restore stock when cancelling
                if (
                    order.status !== "Cancelled" &&
                    status === "Cancelled"
                ) {
                    const restoreStock = db.prepare(`
                        UPDATE products
                        SET stock = stock + ?
                        WHERE id = ?
                    `);

                    for (const item of items) {
                        if (item.product_id) {
                            restoreStock.run(
                                item.quantity,
                                item.product_id
                            );
                        }
                    }
                }

                // Deduct stock again when reopening a cancelled order
                if (
                    order.status === "Cancelled" &&
                    status !== "Cancelled"
                ) {
                    const updateStock = db.prepare(`
                        UPDATE products
                        SET stock = stock - ?
                        WHERE id = ? AND stock >= ?
                    `);

                    for (const item of items) {
                        if (!item.product_id) {
                            throw new Error(
                                "A product from this order no longer exists."
                            );
                        }

                        const result = updateStock.run(
                            item.quantity,
                            item.product_id,
                            item.quantity
                        );

                        if (result.changes !== 1) {
                            throw new Error(
                                "Insufficient stock to reopen this order."
                            );
                        }
                    }
                }

                db.prepare(
                    "UPDATE orders SET status = ? WHERE id = ?"
                ).run(status, id);
            });

            updateOrder();

            res.json({
                success: true,
                message: "Order status updated."
            });

        } catch (error) {
            if (error.message === "ORDER_NOT_FOUND") {
                return res.status(404).json({
                    success: false,
                    message: "Order not found."
                });
            }

            console.error(error);

            res.status(400).json({
                success: false,
                message: error.message || "Could not update order."
            });
        }
    }
);

// ===============================
// ADD PRODUCT
// ===============================

app.post(
    "/api/owner/products",
    requireOwner,
    upload.single("image"),
    (req, res) => {
        try {
            const name = req.body.name;
            const description = req.body.description || "";
            const price = Number(req.body.price);

            const oldPrice =
                req.body.old_price === "" ||
                req.body.old_price == null
                    ? null
                    : Number(req.body.old_price);

            const stock = Number(req.body.stock);

            if (
                typeof name !== "string" ||
                !name.trim() ||
                name.trim().length > 120 ||
                !Number.isFinite(price) ||
                price <= 0 ||
                !Number.isInteger(stock) ||
                stock < 0 ||
                (oldPrice !== null &&
                    (!Number.isFinite(oldPrice) || oldPrice <= 0)) ||
                typeof description !== "string" ||
                description.length > 2000
            ) {
                if (req.file) deleteImage(req.file.filename);

                return res.status(400).json({
                    success: false,
                    message: "Invalid product information."
                });
            }

            const image = req.file
                ? "/uploads/" + req.file.filename
                : null;

            const result = db.prepare(`
                INSERT INTO products
                (name, description, price, old_price, stock, image)
                VALUES (?, ?, ?, ?, ?, ?)
            `).run(
                name.trim(),
                description,
                price,
                oldPrice,
                stock,
                image
            );

            res.status(201).json({
                success: true,
                productId: Number(result.lastInsertRowid),
                image
            });

        } catch (error) {
            if (req.file) deleteImage(req.file.filename);

            console.error(error);

            res.status(500).json({
                success: false,
                message: "Could not add product."
            });
        }
    }
);

// ===============================
// EDIT PRODUCT
// ===============================

app.put(
    "/api/owner/products/:id",
    requireOwner,
    upload.single("image"),
    (req, res) => {
        try {
            const id = Number(req.params.id);
            const name = req.body.name;
            const description = req.body.description || "";
            const price = Number(req.body.price);

            const oldPrice =
                req.body.old_price === "" ||
                req.body.old_price == null
                    ? null
                    : Number(req.body.old_price);

            const stock = Number(req.body.stock);

            if (
                !Number.isInteger(id) ||
                id < 1 ||
                typeof name !== "string" ||
                !name.trim() ||
                name.trim().length > 120 ||
                !Number.isFinite(price) ||
                price <= 0 ||
                !Number.isInteger(stock) ||
                stock < 0 ||
                (oldPrice !== null &&
                    (!Number.isFinite(oldPrice) || oldPrice <= 0)) ||
                typeof description !== "string" ||
                description.length > 2000
            ) {
                if (req.file) deleteImage(req.file.filename);

                return res.status(400).json({
                    success: false,
                    message: "Invalid product information."
                });
            }

            const existing = db.prepare(
                "SELECT * FROM products WHERE id = ?"
            ).get(id);

            if (!existing) {
                if (req.file) deleteImage(req.file.filename);

                return res.status(404).json({
                    success: false,
                    message: "Product not found."
                });
            }

            const image = req.file
                ? "/uploads/" + req.file.filename
                : existing.image;

            db.prepare(`
                UPDATE products
                SET name = ?, description = ?, price = ?,
                    old_price = ?, stock = ?, image = ?
                WHERE id = ?
            `).run(
                name.trim(),
                description,
                price,
                oldPrice,
                stock,
                image,
                id
            );

            if (req.file && existing.image) {
                deleteImage(existing.image);
            }

            res.json({
                success: true,
                message: "Product updated.",
                image
            });

        } catch (error) {
            if (req.file) deleteImage(req.file.filename);

            console.error(error);

            res.status(500).json({
                success: false,
                message: "Could not update product."
            });
        }
    }
);

// ===============================
// DELETE PRODUCT
// ===============================

app.delete(
    "/api/owner/products/:id",
    requireOwner,
    (req, res) => {
        const id = Number(req.params.id);

        if (!Number.isInteger(id) || id < 1) {
            return res.status(400).json({
                success: false,
                message: "Invalid product ID."
            });
        }

        const product = db.prepare(
            "SELECT image FROM products WHERE id = ?"
        ).get(id);

        if (!product) {
            return res.status(404).json({
                success: false,
                message: "Product not found."
            });
        }

        // Do not delete a product used in an active order
        const activeOrder = db.prepare(`
            SELECT order_items.id
            FROM order_items
            JOIN orders ON orders.id = order_items.order_id
            WHERE order_items.product_id = ?
            AND orders.status != 'Cancelled'
            LIMIT 1
        `).get(id);

        if (activeOrder) {
            return res.status(409).json({
                success: false,
                message: "This product belongs to an active order. Cancel the order first."
            });
        }

        db.prepare(
            "DELETE FROM products WHERE id = ?"
        ).run(id);

        if (product.image) {
            deleteImage(product.image);
        }

        res.json({
            success: true,
            message: "Product deleted."
        });
    }
);

// ===============================
// OWNER DASHBOARD PAGE
// ===============================

app.get("/owner", requireOwner, (req, res) => {
    res.sendFile(path.join(__dirname, "Owner.html"));
});

// ===============================
// UPLOAD ERROR HANDLER
// ===============================

app.use((error, req, res, next) => {
    if (error instanceof multer.MulterError) {
        return res.status(400).json({
            success: false,
            message: error.code === "LIMIT_FILE_SIZE"
                ? "حجم الصورة يجب ألا يتجاوز 5 ميجابايت."
                : "حدث خطأ أثناء رفع الصورة."
        });
    }

    if (error) {
        return res.status(400).json({
            success: false,
            message: error.message || "حدث خطأ."
        });
    }

    next();
});

// ===============================
// START SERVER
// ===============================

app.listen(3000, () => {
    console.log("Server running on http://localhost:3000");
    console.log("SQLite database connected!");
    console.log("Owner API ready!");
    console.log("Order API ready!");
});
