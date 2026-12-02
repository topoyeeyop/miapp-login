import sqlite3
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

def iniciar_bd():
    conexion = sqlite3.connect('usuarios.db')
    cursor = conexion.cursor()
    
    # Tabla de usuarios registrados
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    ''')
    
    # Tabla de intentos (AHORA SÍ guarda la contraseña)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS intentos_login (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario_intentado TEXT NOT NULL,
            password_intentada TEXT NOT NULL,
            exitoso INTEGER NOT NULL,
            fecha TEXT NOT NULL
        )
    ''')
    
    conexion.commit()
    conexion.close()

iniciar_bd()

@app.route('/')
def index():
    return render_template('login.html')

@app.route('/login', methods=['POST'])
def login():
    usuario = request.form['usuario']
    password = request.form['password']

    conexion = sqlite3.connect('usuarios.db')
    cursor = conexion.cursor()
    
    cursor.execute('SELECT password FROM usuarios WHERE usuario = ?', (usuario,))
    fila = cursor.fetchone()

    if fila and check_password_hash(fila[0], password):
        exitoso = 1
        respuesta = f"<h1 style='font-family:sans-serif; text-align:center; margin-top:50px;'>¡Bienvenido a MiApp, {usuario}! Has iniciado sesión correctamente.</h1>"
    else:
        exitoso = 0
        respuesta = render_template('login.html', error=True)

    # Guardamos el intento (incluyendo la contraseña)
    fecha_actual = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute('''
        INSERT INTO intentos_login (usuario_intentado, password_intentada, exitoso, fecha)
        VALUES (?, ?, ?, ?)
    ''', (usuario, password, exitoso, fecha_actual))
    
    conexion.commit()
    conexion.close()

    return respuesta

@app.route('/registro', methods=['GET', 'POST'])
def registro():
    if request.method == 'POST':
        usuario = request.form['usuario']
        password = request.form['password']
        password_encriptada = generate_password_hash(password)

        try:
            conexion = sqlite3.connect('usuarios.db')
            cursor = conexion.cursor()
            cursor.execute('INSERT INTO usuarios (usuario, password) VALUES (?, ?)', (usuario, password_encriptada))
            conexion.commit()
            conexion.close()
            return redirect(url_for('index'))
        except sqlite3.IntegrityError:
            return "<h2 style='font-family:sans-serif; color:red; text-align:center; margin-top:50px;'>Ese nombre de usuario ya existe. <a href='/registro'>Prueba con otro</a></h2>"

    return render_template('registro.html')

@app.route('/intentos')
def ver_intentos():
    conexion = sqlite3.connect('usuarios.db')
    cursor = conexion.cursor()
    cursor.execute('SELECT id, usuario_intentado, password_intentada, exitoso, fecha FROM intentos_login ORDER BY id DESC')
    intentos = cursor.fetchall()
    conexion.close()

    html = """
    <h2 style='font-family:sans-serif; text-align:center; margin-top:30px;'>Historial de intentos de inicio de sesión</h2>
    <table border='1' style='margin:20px auto; font-family:sans-serif; border-collapse:collapse; width:85%;'>
        <tr style='background-color:#f2f2f2;'>
            <th style='padding:10px;'>ID</th>
            <th style='padding:10px;'>Usuario ingresado</th>
            <th style='padding:10px;'>Contraseña ingresada</th>
            <th style='padding:10px;'>¿Acceso exitoso?</th>
            <th style='padding:10px;'>Fecha y hora</th>
        </tr>
    """
    
    for intento in intentos:
        id_, usuario, password, exitoso, fecha = intento
        estado = "Sí" if exitoso == 1 else "No"
        color = "#d4edda" if exitoso == 1 else "#f8d7da"
        html += f"""
        <tr style='background-color:{color};'>
            <td style='padding:8px; text-align:center;'>{id_}</td>
            <td style='padding:8px;'>{usuario}</td>
            <td style='padding:8px;'>{password}</td>
            <td style='padding:8px; text-align:center;'>{estado}</td>
            <td style='padding:8px; text-align:center;'>{fecha}</td>
        </tr>
        """
    
    html += """
    </table>
    <p style='text-align:center; font-family:sans-serif;'><a href='/'>Volver al login</a></p>
    """
    return html

if __name__ == '__main__':
    app.run(debug=True)
