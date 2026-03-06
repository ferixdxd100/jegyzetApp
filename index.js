const express = require("express");
const mysql = require("mysql2");
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const emailValidator = require('node-email-verifier')

//config
const PORT = 3001;
const HOST = 'localhost'
const JWT_SECRET = '12345'
const JWT_SECRET_IN = '7d'
const COOKIE_NAME = 'auth_token'

// cookie beallitas

const COOKIE_OPTS = {
    httpOnly: true,
    secure: false,
    sameSite: 'lax',
    path: '/',
    maxAge: 7 * 24 * 60 * 60 * 1000,
}
// adatbazis bealitas
const db = mysql.createPool({
    host: 'localhost',
    port: '3001',
    user: 'root',
    password: '',
    database: 'jegyzetapp'
})
//APP
const app = express();
app.use(express.json())
app.use(cookieParser())
app.use(cors({
    origin: '*',
    credentials: true
}))
function auth(req, res, next) {
    const token = req.cookies[COOKIE_NAME];
    if(!token){
        return res.status(409).json({message:"nincs bejelenkezve"})
    }
    try{
        req.user=jwt.verify(token, JWT_SECRET)
        next();
    }catch(error){
        return res.status(410).json({message:"nem ervenyes token"})
    };
}

//VÉGPONTOK

app.post("/register", async (req, res) => {
    const { felhasznalonev, email, jelszo, admin } = req.body;

    if (!email || !felhasznalonev || !jelszo || admin === undefined) {
        return res.status(400).json({message:"hianyzo bemeneti adatok"})
    }

    // egydiseg elenörzés
    try {
        const isValid = await emailValidator(email)
        if (!isValid) {
            return res.status(401).json({ message: "nem valos email cim" })
        }
        const emailFelhasznaloSQL = 'SELECT * FROM felhasznalo WHERE email=? OR felhasznalonev=?'
        const [exists] = await db.query(emailFelhasznaloSQL, [email, felhasznalonev]);
        if (exists.length) {
            return res.status(402).json({ message: "az email vag  a felhasznalo nev foglalt" })
        }
        const hash = await bcrypt.hash(jelszo, 10);
        const regisztracio = 'INSERT INTO felhasznalo(email, felhasznalonev, jelszo,admin) VALUES (?,?,?,?)'
        const [result] = await db.query(regisztracio, [email, felhasznalonev, hash, admin]);

        return res.status(200).json({
            message: "sikeres regisztrácio",
            id: result.insertId
        })
    } catch (error) {
        console.log(error);
        return res.status(500).json({ message: "Szerverhiba" })
    }
})

app.post('/belepes', async (req, res) => {
    const { felhasznaloVagyEmail, jelszo } = req.body;
    if (!felhasznaloVagyEmail || !jelszo) {
        return res.status(400).json({ message: "hinyos belépesi adatok" })
    }
    try {
        const isValid = await emailValidator(felhasznaloVagyEmail)
        let hashJelszo = "";
        let user = {}
        if (isValid) {
            const sql = 'SELECT * FROM felhasznalo WHERE email=?'
            const [rows] = await db.query(sql, [felhasznaloVagyEmail]);
            if (rows.length) {
                user = rows[0];
                hashJelszo = user.jelszo;
            } else {
                return res.status(401).json({ message: "ezzel a felhasznalo nevel nem regisztráltak" })
            }

        } else {
            const sql = 'SELECT * FROM felhasznalo WHERE felhasznalonev =?'
            const [rows] = await db.query(sql, [felhasznaloVagyEmail]);
            if (rows.length) {
                user = rows[0];
                hashJelszo = user.jelszo;
            } else {
                return res.status(401).json({ message: "ezzel a felhasznalonevel még nem regisztráltak" })
            }
        }

        const ok = bcrypt.compare(jelszo, hashJelszo)
        if (!ok) {
            return res.status(403).json({ message: "Rosz jelszot adot meg" })
        }

        const token = jwt.sign(
            { id: user.id, email: user.email, felhasznalonev: user.felhasznalonev, admin: user.admin },
            JWT_SECRET,
            { expiresIn: JWT_EXPIRES_IN }
        )


        res.cookie(COOKIE_NAME, token, COOKIE_OPTS)
        res.status(200).json({ message: "sikeres belepés" })
    } catch (error) {
        console.log(error)
        return res.status(500).json({ message: "szerverhiba" })
    }
})

app.post('/kiselentkezes',auth, async(req, res)=>{
    res.clearCookie(COOKIE_NAME,{path:'/'});
    res.status(200).json({message:"sikeres kijelenkezes"})
})

app.get('/adataim' ,auth, async (req, res)=>{
    res.status(200).json(req.user)
})



app.listen(PORT, HOST, () => {
    console.log(`API fut: http://${HOST}:${PORT}/`);
})
