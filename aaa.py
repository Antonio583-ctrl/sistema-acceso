# =============================================
# Sistema de Control Administrativo - Versión Mejorada
# Con interfaz gráfica y base de datos SQLite
# =============================================

import hashlib
from datetime import datetime
import sqlite3
import tkinter as tk
from tkinter import ttk, messagebox
import os

# =============================================
# BASE DE DATOS (SQLite)
# =============================================

class BaseDatos:
    def __init__(self):
        self.conexion = None
        self.conectar()
        self.crear_tablas()
    
    def conectar(self):
        """Establece conexión con la base de datos"""
        try:
            self.conexion = sqlite3.connect('sistema_acceso.db')
            return True
        except sqlite3.Error as e:
            print(f"Error al conectar a la base de datos: {e}")
            return False
    
    def crear_tablas(self):
        """Crea las tablas necesarias si no existen"""
        try:
            cursor = self.conexion.cursor()
            
            # Tabla de usuarios
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS usuarios (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    usuario TEXT UNIQUE NOT NULL,
                    password TEXT NOT NULL,
                    fecha_registro TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Tabla de logs de acceso
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS logs_acceso (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    usuario TEXT NOT NULL,
                    fecha TIMESTAMP NOT NULL,
                    estado TEXT NOT NULL
                )
            ''')
            
            # Tabla de intentos fallidos
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS intentos_fallidos (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    usuario TEXT UNIQUE NOT NULL,
                    intentos INTEGER DEFAULT 0,
                    ultimo_intento TIMESTAMP
                )
            ''')
            
            self.conexion.commit()
            
            # Insertar usuario admin por defecto si no existe
            cursor.execute("SELECT COUNT(*) FROM usuarios WHERE usuario = 'admin'")
            if cursor.fetchone()[0] == 0:
                password_hash = hashlib.sha256("admin123".encode()).hexdigest()
                cursor.execute(
                    "INSERT INTO usuarios (usuario, password) VALUES (?, ?)",
                    ('admin', password_hash)
                )
                self.conexion.commit()
            
            cursor.close()
            
        except sqlite3.Error as e:
            print(f"Error al crear tablas: {e}")

# =============================================
# MODELO (Lógica del Sistema)
# =============================================

class SistemaAcceso:
    def __init__(self):
        self.db = BaseDatos()
        self.MAX_INTENTOS = 3
        self.usuario_actual = None
        
    def _hash_password(self, password):
        """Genera hash SHA-256 de la contraseña"""
        return hashlib.sha256(password.encode()).hexdigest()
    
    def registrar_usuario(self, usuario, password):
        """Registra un nuevo usuario en la base de datos"""
        try:
            cursor = self.db.conexion.cursor()
            
            # Verificar si el usuario ya existe
            cursor.execute("SELECT id FROM usuarios WHERE usuario = ?", (usuario,))
            if cursor.fetchone():
                cursor.close()
                return False, "Usuario ya existe"
            
            # Registrar nuevo usuario
            password_hash = self._hash_password(password)
            cursor.execute(
                "INSERT INTO usuarios (usuario, password) VALUES (?, ?)",
                (usuario, password_hash)
            )
            
            self.db.conexion.commit()
            cursor.close()
            
            return True, "Usuario registrado exitosamente"
            
        except sqlite3.Error as e:
            return False, f"Error en la base de datos: {e}"
    
    def validar_login(self, usuario, password):
        """Valida las credenciales del usuario"""
        try:
            cursor = self.db.conexion.cursor()
            
            # Verificar intentos fallidos
            cursor.execute(
                "SELECT intentos FROM intentos_fallidos WHERE usuario = ?",
                (usuario,)
            )
            resultado = cursor.fetchone()
            intentos_actuales = resultado[0] if resultado else 0
            
            if intentos_actuales >= self.MAX_INTENTOS:
                cursor.close()
                return False, "Cuenta bloqueada por múltiples intentos fallidos"
            
            # Verificar usuario y contraseña
            password_hash = self._hash_password(password)
            cursor.execute(
                "SELECT id FROM usuarios WHERE usuario = ? AND password = ?",
                (usuario, password_hash)
            )
            
            if cursor.fetchone():
                # Login exitoso
                self.usuario_actual = usuario
                
                # Reiniciar intentos fallidos
                cursor.execute(
                    "DELETE FROM intentos_fallidos WHERE usuario = ?",
                    (usuario,)
                )
                
                # Registrar log exitoso
                fecha = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                cursor.execute(
                    "INSERT INTO logs_acceso (usuario, fecha, estado) VALUES (?, ?, ?)",
                    (usuario, fecha, "EXITOSO")
                )
                
                self.db.conexion.commit()
                cursor.close()
                return True, f"Acceso concedido. Bienvenido, {usuario}!"
            else:
                # Login fallido
                intentos_actuales += 1
                fecha = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                
                if resultado:
                    cursor.execute(
                        "UPDATE intentos_fallidos SET intentos = ?, ultimo_intento = ? WHERE usuario = ?",
                        (intentos_actuales, fecha, usuario)
                    )
                else:
                    cursor.execute(
                        "INSERT INTO intentos_fallidos (usuario, intentos, ultimo_intento) VALUES (?, ?, ?)",
                        (usuario, intentos_actuales, fecha)
                    )
                
                # Registrar log fallido
                cursor.execute(
                    "INSERT INTO logs_acceso (usuario, fecha, estado) VALUES (?, ?, ?)",
                    (usuario, fecha, "FALLIDO")
                )
                
                self.db.conexion.commit()
                cursor.close()
                
                if intentos_actuales >= self.MAX_INTENTOS:
                    return False, f"Cuenta bloqueada. Demasiados intentos fallidos ({self.MAX_INTENTOS})"
                return False, f"Credenciales inválidas. Intentos restantes: {self.MAX_INTENTOS - intentos_actuales}"
                
        except sqlite3.Error as e:
            return False, f"Error en la base de datos: {e}"
    
    def cerrar_sesion(self):
        """Cierra la sesión del usuario actual"""
        self.usuario_actual = None
        return "Sesión cerrada exitosamente"
    
    def obtener_log_accesos(self):
        """Obtiene todos los logs de acceso"""
        try:
            cursor = self.db.conexion.cursor()
            cursor.execute(
                "SELECT fecha, usuario, estado FROM logs_acceso ORDER BY fecha DESC LIMIT 50"
            )
            logs = cursor.fetchall()
            cursor.close()
            
            if not logs:
                return "No hay registros de acceso aún."
            
            resultado = []
            for fecha, usuario, estado in logs:
                resultado.append(f"{fecha} | Usuario: {usuario} | Acceso: {estado}")
            
            return "\n".join(resultado)
            
        except sqlite3.Error:
            return "Error al obtener logs"
    
    def obtener_estadisticas(self):
        """Obtiene estadísticas del sistema"""
        try:
            cursor = self.db.conexion.cursor()
            
            # Usuarios registrados
            cursor.execute("SELECT COUNT(*) FROM usuarios")
            usuarios_registrados = cursor.fetchone()[0]
            
            # Accesos exitosos
            cursor.execute("SELECT COUNT(*) FROM logs_acceso WHERE estado = 'EXITOSO'")
            exitosos = cursor.fetchone()[0]
            
            # Accesos fallidos
            cursor.execute("SELECT COUNT(*) FROM logs_acceso WHERE estado = 'FALLIDO'")
            fallidos = cursor.fetchone()[0]
            
            cursor.close()
            
            return {
                "usuarios": usuarios_registrados,
                "accesos_exitosos": exitosos,
                "accesos_fallidos": fallidos,
                "total_accesos": exitosos + fallidos
            }
            
        except sqlite3.Error:
            return {"usuarios": 0, "accesos_exitosos": 0, "accesos_fallidos": 0, "total_accesos": 0}

# =============================================
# INTERFAZ GRÁFICA (Tkinter)
# =============================================

class InterfazGrafica:
    def __init__(self, sistema):
        self.sistema = sistema
        self.ventana = tk.Tk()
        self.ventana.title("Sistema de Control de Acceso Corporativo")
        self.ventana.geometry("600x500")
        
        # Configurar estilo
        self.configurar_estilo()
        
        # Frame principal
        self.frame_actual = None
        
        # Mostrar ventana de login al inicio
        self.mostrar_login()
    
    def configurar_estilo(self):
        """Configura los estilos de la interfaz"""
        style = ttk.Style()
        style.theme_use('clam')
        
        # Colores
        self.color_principal = "#2c3e50"
        self.color_secundario = "#3498db"
        self.color_exito = "#27ae60"
        self.color_error = "#e74c3c"
        self.color_fondo = "#ecf0f1"
        
        # Configurar ventana
        self.ventana.configure(bg=self.color_fondo)
    
    def limpiar_ventana(self):
        """Limpia todos los widgets de la ventana"""
        for widget in self.ventana.winfo_children():
            widget.destroy()
        self.frame_actual = None
    
    def crear_titulo(self, texto):
        """Crea un título centrado"""
        titulo = tk.Label(
            self.ventana,
            text=texto,
            font=("Arial", 18, "bold"),
            bg=self.color_fondo,
            fg=self.color_principal
        )
        titulo.pack(pady=20)
        return titulo
    
    def crear_boton(self, texto, comando):
        """Crea un botón estilizado"""
        boton = tk.Button(
            self.ventana,
            text=texto,
            command=comando,
            font=("Arial", 10),
            bg=self.color_secundario,
            fg="white",
            padx=20,
            pady=10,
            relief="flat",
            cursor="hand2"
        )
        boton.pack(pady=5)
        return boton
    
    def crear_campo(self, etiqueta, mostrar="*"):
        """Crea un campo de entrada con etiqueta"""
        frame = tk.Frame(self.ventana, bg=self.color_fondo)
        frame.pack(pady=10)
        
        label = tk.Label(
            frame,
            text=etiqueta + ":",
            font=("Arial", 10),
            bg=self.color_fondo,
            fg=self.color_principal,
            width=15,
            anchor="e"
        )
        label.pack(side="left", padx=(0, 10))
        
        if mostrar == "*":
            entrada = tk.Entry(frame, show="*", font=("Arial", 10), width=25)
        else:
            entrada = tk.Entry(frame, font=("Arial", 10), width=25)
        
        entrada.pack(side="left")
        return entrada
    
    def mostrar_login(self):
        """Muestra la pantalla de login"""
        self.limpiar_ventana()
        
        self.crear_titulo("Inicio de Sesión")
        
        # Campos de entrada
        self.entrada_usuario = self.crear_campo("Usuario", "")
        self.entrada_password = self.crear_campo("Contraseña", "*")
        
        # Botones
        self.crear_boton("Iniciar Sesión", self.login)
        self.crear_boton("Registrarse", self.mostrar_registro)
        self.crear_boton("Ver Estadísticas", self.mostrar_estadisticas)
        self.crear_boton("Salir", self.ventana.quit)
    
    def mostrar_registro(self):
        """Muestra la pantalla de registro"""
        self.limpiar_ventana()
        
        self.crear_titulo("Registro de Usuario")
        
        # Campos de entrada
        self.entrada_nuevo_usuario = self.crear_campo("Nuevo Usuario", "")
        self.entrada_nuevo_password = self.crear_campo("Nueva Contraseña", "*")
        
        # Botones
        self.crear_boton("Registrar", self.registrar)
        self.crear_boton("Volver al Login", self.mostrar_login)
    
    def mostrar_menu_principal(self):
        """Muestra el menú principal después del login"""
        self.limpiar_ventana()
        
        self.crear_titulo(f"Bienvenido, {self.sistema.usuario_actual}")
        
        # Botones del menú
        self.crear_boton("Área Restringida", self.mostrar_area_restringida)
        self.crear_boton("Ver Estadísticas", self.mostrar_estadisticas)
        self.crear_boton("Ver Log de Accesos", self.mostrar_log_accesos)
        self.crear_boton("Cerrar Sesión", self.cerrar_sesion)
    
    def mostrar_area_restringida(self):
        """Muestra el área restringida"""
        self.limpiar_ventana()
        
        self.crear_titulo("Área Restringida")
        
        info = tk.Label(
            self.ventana,
            text="""Información confidencial del sistema:

• Plan estratégico corporativo
• Reportes financieros trimestrales
• Proyectos en desarrollo
• Base de datos de clientes
• Documentación de seguridad""",
            font=("Arial", 11),
            bg=self.color_fondo,
            fg=self.color_principal,
            justify="left"
        )
        info.pack(pady=20)
        
        self.crear_boton("Volver al Menú", self.mostrar_menu_principal)
    
    def mostrar_estadisticas(self):
        """Muestra las estadísticas del sistema"""
        estadisticas = self.sistema.obtener_estadisticas()
        
        self.limpiar_ventana()
        self.crear_titulo("Estadísticas del Sistema")
        
        # Crear frame para estadísticas
        frame_stats = tk.Frame(self.ventana, bg=self.color_fondo)
        frame_stats.pack(pady=20)
        
        # Mostrar cada estadística
        stats_text = f"""Usuarios registrados: {estadisticas['usuarios']}
Accesos exitosos: {estadisticas['accesos_exitosos']}
Accesos fallidos: {estadisticas['accesos_fallidos']}
Total de intentos: {estadisticas['total_accesos']}"""
        
        if estadisticas['total_accesos'] > 0:
            porcentaje = (estadisticas['accesos_exitosos'] / estadisticas['total_accesos']) * 100
            stats_text += f"\nTasa de éxito: {porcentaje:.1f}%"
        
        label_stats = tk.Label(
            frame_stats,
            text=stats_text,
            font=("Courier", 11),
            bg=self.color_fondo,
            fg=self.color_principal,
            justify="left"
        )
        label_stats.pack()
        
        # Botones según si hay sesión activa
        if self.sistema.usuario_actual:
            self.crear_boton("Volver al Menú", self.mostrar_menu_principal)
        else:
            self.crear_boton("Volver al Login", self.mostrar_login)
    
    def mostrar_log_accesos(self):
        """Muestra el log de accesos"""
        logs = self.sistema.obtener_log_accesos()
        
        self.limpiar_ventana()
        self.crear_titulo("Registro de Accesos")
        
        # Crear área de texto con scroll
        frame_logs = tk.Frame(self.ventana)
        frame_logs.pack(pady=10, padx=20, fill="both", expand=True)
        
        scrollbar = tk.Scrollbar(frame_logs)
        scrollbar.pack(side="right", fill="y")
        
        texto_logs = tk.Text(
            frame_logs,
            wrap="word",
            yscrollcommand=scrollbar.set,
            font=("Courier", 9),
            bg="#f8f9fa",
            height=15
        )
        texto_logs.pack(side="left", fill="both", expand=True)
        scrollbar.config(command=texto_logs.yview)
        
        # Insertar logs
        texto_logs.insert("1.0", logs)
        texto_logs.config(state="disabled")
        
        # Botón según sesión
        if self.sistema.usuario_actual:
            self.crear_boton("Volver al Menú", self.mostrar_menu_principal)
        else:
            self.crear_boton("Volver al Login", self.mostrar_login)
    
    def login(self):
        """Maneja el proceso de login"""
        usuario = self.entrada_usuario.get().strip()
        password = self.entrada_password.get().strip()
        
        if not usuario or not password:
            messagebox.showerror("Error", "Por favor complete todos los campos")
            return
        
        exito, mensaje = self.sistema.validar_login(usuario, password)
        
        if exito:
            messagebox.showinfo("Éxito", mensaje)
            self.mostrar_menu_principal()
        else:
            messagebox.showerror("Error", mensaje)
    
    def registrar(self):
        """Maneja el proceso de registro"""
        usuario = self.entrada_nuevo_usuario.get().strip()
        password = self.entrada_nuevo_password.get().strip()
        
        if not usuario or not password:
            messagebox.showerror("Error", "Por favor complete todos los campos")
            return
        
        if len(password) < 4:
            messagebox.showerror("Error", "La contraseña debe tener al menos 4 caracteres")
            return
        
        exito, mensaje = self.sistema.registrar_usuario(usuario, password)
        
        if exito:
            messagebox.showinfo("Éxito", mensaje)
            self.mostrar_login()
        else:
            messagebox.showerror("Error", mensaje)
    
    def cerrar_sesion(self):
        """Maneja el cierre de sesión"""
        mensaje = self.sistema.cerrar_sesion()
        messagebox.showinfo("Sesión", mensaje)
        self.mostrar_login()
    
    def ejecutar(self):
        """Ejecuta la aplicación"""
        self.ventana.mainloop()

# =============================================
# MODO CONSOLA (compatible con tu versión anterior)
# =============================================

def ejecutar_modo_consola():
    """Ejecuta el sistema en modo consola"""
    print("\n" + "="*50)
    print("  MODO CONSOLA")
    print("="*50)
    
    sistema = SistemaAcceso()
    vista = VistaConsola()
    controlador = ControladorAcceso()
    controlador.modelo = sistema
    controlador.vista = vista
    controlador.ejecutar()

# =============================================
# VISTA CONSOLA (mantenida para compatibilidad)
# =============================================

class VistaConsola:
    @staticmethod
    def mostrar_banner():
        print("\n" + "="*50)
        print("   CONTROL DE ACCESO CORPORATIVO")
        print("="*50)
    
    @staticmethod
    def mostrar_menu_principal():
        print("\n MENÚ PRINCIPAL")
        print("1. Iniciar sesión")
        print("2. Registrar nuevo usuario")
        print("3. Ver estadísticas")
        print("4. Ver log de accesos")
        print("5. Modo gráfico")
        print("6. Salir")
        return input("\nSeleccione una opción: ")
    
    @staticmethod
    def solicitar_credenciales():
        print("\n--- INICIO DE SESIÓN ---")
        usuario = input("Usuario: ")
        password = input("Password: ")
        return usuario, password
    
    @staticmethod
    def mostrar_mensaje(titulo, mensaje):
        print(f"\n=== {titulo} ===")
        print(mensaje)
        input("\nPresione Enter para continuar...")

# =============================================
# CONTROLADOR CONSOLA
# =============================================

class ControladorAcceso:
    def __init__(self):
        self.modelo = SistemaAcceso()
        self.vista = VistaConsola()
    
    def ejecutar(self):
        while True:
            self.vista.mostrar_banner()
            opcion = self.vista.mostrar_menu_principal()
            
            if opcion == "1":
                usuario, password = self.vista.solicitar_credenciales()
                exito, mensaje = self.modelo.validar_login(usuario, password)
                self.vista.mostrar_mensaje("RESULTADO", mensaje)
                if exito:
                    self.menu_usuario()
            
            elif opcion == "2":
                usuario = input("Nuevo usuario: ")
                password = input("Nueva contraseña: ")
                exito, mensaje = self.modelo.registrar_usuario(usuario, password)
                self.vista.mostrar_mensaje("REGISTRO", mensaje)
            
            elif opcion == "3":
                stats = self.modelo.obtener_estadisticas()
                print("\n=== ESTADÍSTICAS ===")
                for key, value in stats.items():
                    print(f"{key}: {value}")
                input("\nPresione Enter...")
            
            elif opcion == "4":
                logs = self.modelo.obtener_log_accesos()
                print("\n=== LOGS DE ACCESO ===")
                print(logs)
                input("\nPresione Enter...")
            
            elif opcion == "5":
                print("\nCambiando a modo gráfico...")
                sistema = SistemaAcceso()
                app = InterfazGrafica(sistema)
                app.ejecutar()
                break
            
            elif opcion == "6":
                print("\n¡Hasta pronto!")
                break
    
    def menu_usuario(self):
        while self.modelo.usuario_actual:
            print(f"\nSESIÓN: {self.modelo.usuario_actual}")
            print("1. Área restringida")
            print("2. Ver estadísticas")
            print("3. Ver logs")
            print("4. Cerrar sesión")
            
            opcion = input("\nOpción: ")
            
            if opcion == "1":
                print("\n=== ÁREA RESTRINGIDA ===")
                print("Información confidencial...")
                input("\nPresione Enter...")
            
            elif opcion == "4":
                self.modelo.cerrar_sesion()
                break

# =============================================
# PUNTO DE ENTRADA PRINCIPAL
# =============================================

if __name__ == "__main__":
    print("Sistema de Control de Acceso Corporativo")
    print("="*50)
    
    # Crear archivo de base de datos si no existe
    if not os.path.exists('sistema_acceso.db'):
        print("Creando base de datos inicial...")
        db = BaseDatos()
        print("Base de datos creada exitosamente!")
    
    # Preguntar modo de ejecución
    print("\nSeleccione modo de ejecución:")
    print("1. Modo gráfico (recomendado)")
    print("2. Modo consola")
    print("3. Demostración automática")
    
    modo = input("\nOpción (1): ") or "1"
    
    if modo == "1":
        # Modo gráfico
        sistema = SistemaAcceso()
        app = InterfazGrafica(sistema)
        app.ejecutar()
    
    elif modo == "2":
        # Modo consola
        ejecutar_modo_consola()
    
    elif modo == "3":
        # Modo demostración
        sistema = SistemaAcceso()
        print("\n=== DEMOSTRACIÓN ===")
        
        # Registrar usuario demo
        exito, mensaje = sistema.registrar_usuario("demo", "demo123")
        print(f"Registro demo: {mensaje}")
        
        # Login exitoso
        exito, mensaje = sistema.validar_login("demo", "demo123")
        print(f"Login demo: {mensaje}")
        
        # Mostrar estadísticas
        stats = sistema.obtener_estadisticas()
        print(f"\nEstadísticas: {stats}")
        
        input("\nPresione Enter para continuar al modo gráfico...")
        app = InterfazGrafica(sistema)
        app.ejecutar()
    
    else:
        print("Opción no válida. Saliendo...")