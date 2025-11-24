import com.sun.net.httpserver.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.time.*;
import java.util.*;

public class Login {
	public static void main(String[] args) throws Exception {
		String base = "c:\\Users\\63915\\Desktop\\Application Scanner";
		Path usersPath = Paths.get(base, "users.txt");
		ensureUsersFile(usersPath);

		Map<String,String> users = loadUsers(usersPath);
		Map<String,String> sessions = Collections.synchronizedMap(new HashMap<>());

		HttpServer server = HttpServer.create(new InetSocketAddress(8000), 0);

		// serve static files (Login.html, Logout.html, style.css)
		server.createContext("/", exchange -> {
			URI req = exchange.getRequestURI();
			String path = req.getPath();
			if (path.equals("/")) path = "/Login.html";
			Path file = Paths.get(base, path.replaceFirst("^/+", ""));
			if (!Files.exists(file) || Files.isDirectory(file)) {
				byte[] notFound = "404 Not Found".getBytes(StandardCharsets.UTF_8);
				exchange.sendResponseHeaders(404, notFound.length);
				exchange.getResponseBody().write(notFound);
				exchange.close();
				return;
			}
			String ct = guessContentType(file.toString());
			exchange.getResponseHeaders().set("Content-Type", ct+"; charset=utf-8");
			byte[] data = Files.readAllBytes(file);
			exchange.sendResponseHeaders(200, data.length);
			exchange.getResponseBody().write(data);
			exchange.close();
		});

		// login handler
		server.createContext("/login", exchange -> {
			if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
				exchange.getResponseHeaders().set("Location", "/Login.html");
				exchange.sendResponseHeaders(302, -1);
				exchange.close();
				return;
			}
			String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
			Map<String,String> form = parseForm(body);
			String username = form.getOrDefault("username", "").trim();
			String password = form.getOrDefault("password", "");
			String hash = sha256(password);
			if (users.containsKey(username) && users.get(username).equals(hash)) {
				String sessionId = UUID.randomUUID().toString();
				sessions.put(sessionId, username);
				exchange.getResponseHeaders().add("Set-Cookie", "SESSION=" + sessionId + "; Path=/; HttpOnly");
				// redirect to home with username so the page can greet the student
				exchange.getResponseHeaders().set("Location", "/home?user=" + URLEncoder.encode(username, "UTF-8"));
				exchange.sendResponseHeaders(302, -1);
				exchange.close();
			} else {
				String resp = "<html><body><p>Invalid credentials.</p><a href=\"/Login.html\">Back</a></body></html>";
				byte[] b = resp.getBytes(StandardCharsets.UTF_8);
				exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
				exchange.sendResponseHeaders(401, b.length);
				exchange.getResponseBody().write(b);
				exchange.close();
			}
		});

		// signup handler (create new user)
		server.createContext("/signup", exchange -> {
			if ("GET".equalsIgnoreCase(exchange.getRequestMethod())) {
				// redirect to static SignIn.html (static server handles actual file)
				exchange.getResponseHeaders().set("Location", "/SignIn.html");
				exchange.sendResponseHeaders(302, -1);
				exchange.close();
				return;
			}
			if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
				exchange.getResponseHeaders().set("Location", "/SignIn.html");
				exchange.sendResponseHeaders(302, -1);
				exchange.close();
				return;
			}
			String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
			Map<String,String> form = parseForm(body);
			String username = form.getOrDefault("username", "").trim();
			String password = form.getOrDefault("password", "");
			String password2 = form.getOrDefault("password2", "");

			if (username.isEmpty() || password.length() < 6) {
				String resp = "<html><body><p class='error'>Username required and password must be at least 6 characters.</p>"
					+ "<a href=\"/SignIn.html\">Back</a></body></html>";
				byte[] b = resp.getBytes(StandardCharsets.UTF_8);
				exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
				exchange.sendResponseHeaders(400, b.length);
				exchange.getResponseBody().write(b);
				exchange.close();
				return;
			}
			if (!password.equals(password2)) {
				String resp = "<html><body><p class='error'>Passwords do not match.</p><a href=\"/SignIn.html\">Back</a></body></html>";
				byte[] b = resp.getBytes(StandardCharsets.UTF_8);
				exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
				exchange.sendResponseHeaders(400, b.length);
				exchange.getResponseBody().write(b);
				exchange.close();
				return;
			}

			synchronized (users) {
				if (users.containsKey(username)) {
					String resp = "<html><body><p class='error'>Username already exists.</p><a href=\"/SignIn.html\">Back</a></body></html>";
					byte[] b = resp.getBytes(StandardCharsets.UTF_8);
					exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
					exchange.sendResponseHeaders(409, b.length);
					exchange.getResponseBody().write(b);
					exchange.close();
					return;
				}
				// append to users.txt
				String hashed = sha256(password);
				String line = username + ":" + hashed + System.lineSeparator();
				try {
					Files.write(usersPath, line.getBytes(StandardCharsets.UTF_8), StandardOpenOption.CREATE, StandardOpenOption.APPEND);
					users.put(username, hashed);
				} catch (IOException ioe) {
					String resp = "<html><body><p class='error'>Could not create user, try again.</p><a href=\"/SignIn.html\">Back</a></body></html>";
					byte[] b = resp.getBytes(StandardCharsets.UTF_8);
					exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
					exchange.sendResponseHeaders(500, b.length);
					exchange.getResponseBody().write(b);
					exchange.close();
					return;
				}
			}

			// success: do NOT auto-login. Ask user to sign in to verify the account.
			String resp = "<html><head><link rel=\"stylesheet\" href=\"/style.css\"></head><body>"
				+ "<div class=\"card\"><div class=\"header-logo\"><div class=\"logo-badge\">AS</div></div>"
				+ "<h2>Account Created</h2>"
				+ "<p class='success'>User <strong>" + escapeHtml(username) + "</strong> was created.</p>"
				+ "<p class='hint'>Please sign in to verify your new account.</p>"
				+ "<div style='margin-top:12px'><a class='button' href='/Login.html'>Sign in</a></div>"
				+ "</div></body></html>";
			byte[] b = resp.getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
			exchange.sendResponseHeaders(201, b.length);
			exchange.getResponseBody().write(b);
			exchange.close();
		});

		// welcome (protected)
		server.createContext("/welcome", exchange -> {
			String session = readSessionCookie(exchange.getRequestHeaders().getFirst("Cookie"));
			String user = session == null ? null : sessions.get(session);
			if (user == null) {
				exchange.getResponseHeaders().set("Location", "/Login.html");
				exchange.sendResponseHeaders(302, -1);
				exchange.close();
				return;
			}
			String resp = "<html><head><link rel=\"stylesheet\" href=\"/style.css\"></head><body>"
				+ "<div class=\"card\"><div class=\"header-logo\"><div class=\"logo-badge\">AS</div></div>"
				+ "<h2>Welcome, " + escapeHtml(user) + " 👋</h2>"
				+ "<p class='hint'>You're signed in. Explore the scanner or sign out below.</p>"
				+ "<a class=\"button\" href=\"/logout\">Sign out</a>"
				+ "<p style='margin-top:12px'><a class='small-link' href='/SignIn.html'>Create another account</a></p>"
				+ "</div></body></html>";
			byte[] b = resp.getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
			exchange.sendResponseHeaders(200, b.length);
			exchange.getResponseBody().write(b);
			exchange.close();
		});

		// serve protected homepage (student-friendly mini-quiz) only when session is valid
		server.createContext("/home", exchange -> {
			String session = readSessionCookie(exchange.getRequestHeaders().getFirst("Cookie"));
			String user = session == null ? null : sessions.get(session);
			if (user == null) {
				// not logged in -> require login to view the homepage
				exchange.getResponseHeaders().set("Location", "/Login.html");
				exchange.sendResponseHeaders(302, -1);
				exchange.close();
				return;
			}
			// serve the interactive quiz page with server-side greeting (includes answer box)
			String resp = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\" />"
				+ "<title>Study Quest — Mini Quiz</title>"
				+ "<link rel=\"stylesheet\" href=\"/style.css\" />"
				+ "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\" />"
				+ "</head><body>"
				+ "<div class=\"card\" id=\"app\">"
				+ "<div class=\"header-logo\"><div class=\"logo-badge\">AS</div></div>"
				+ "<h2>Welcome, " + escapeHtml(user) + " 👋</h2>"
				+ "<p class=\"hint\">A quick study mini-game to test your knowledge and earn a score — have fun!</p>"
				+ "<div class=\"dashboard\" id=\"game\">"
				+ "<div class=\"scorebar\"><div class=\"score\">Score: <span id=\"score\">0</span></div>"
				+ "<div class=\"progress\" title=\"progress\"><i id=\"prog\"></i></div></div>"
				+ "<div class=\"question\" id=\"qbox\">Loading question...</div>"
				+ "<div class=\"choices\" id=\"choices\"></div>"
				+ "<div class=\"answer-box\" id=\"answerBox\"><span class=\"label\">Your answer</span><div id=\"answerText\">—</div></div>"
				+ "<div class=\"controls\"><button class=\"button\" id=\"nextBtn\" style=\"display:none\">Next</button>"
				+ "<a class=\"small-link\" href=\"/logout\">Sign out</a></div>"
				+ "<div class=\"tip\" id=\"tip\"></div>"
				+ "<div class=\"final\" id=\"final\" style=\"display:none\"></div>"
				+ "</div></div>"
				+ "<script>"
				+ "const questions = ["
				+ "{q:'What is 5 × 6?', choices:['11','30','56','20'], a:1, tip:'Multiply numbers. 5 groups of 6.'},"
				+ "{q:'Which planet is known as the Red Planet?', choices:['Earth','Mars','Jupiter','Venus'], a:1, tip:'Look for the rust-red color.'},"
				+ "{q:'What is the capital of France?', choices:['Berlin','Rome','Madrid','Paris'], a:3, tip:'Famous for the Eiffel Tower.'},"
				+ "{q:'Which is a prime number?', choices:['12','15','17','21'], a:2, tip:'Prime numbers are only divisible by 1 and themselves.'},"
				+ "{q:'H2O is the chemical formula for?', choices:['Hydrogen','Salt','Water','Oxygen'], a:2, tip:'Two hydrogens and one oxygen.'}"
				+ "];"
				+ "let idx=0, score=0, answered=false;"
				+ "const qbox=document.getElementById('qbox'), choicesEl=document.getElementById('choices'),"
				+ "scoreEl=document.getElementById('score'), progEl=document.getElementById('prog'),"
				+ "tipEl=document.getElementById('tip'), nextBtn=document.getElementById('nextBtn'), finalEl=document.getElementById('final'),"
				+ "answerBox=document.getElementById('answerBox'), answerText=document.getElementById('answerText');"
				+ "function render(){ if(idx>=questions.length){ showFinal(); return;} const item=questions[idx]; qbox.textContent=(idx+1)+'. '+item.q; choicesEl.innerHTML=''; item.choices.forEach((c,i)=>{ const btn=document.createElement('button'); btn.className='choice-btn'; btn.textContent=c; btn.onclick=()=>choose(i,btn); choicesEl.appendChild(btn); }); answerText.textContent='—'; answerBox.classList.remove('correct','wrong'); updateProgress(); tipEl.textContent=''; nextBtn.style.display='none'; answered=false; }"
				+ "function choose(i,btn){ if(answered) return; answered=true; const item=questions[idx]; const buttons=document.querySelectorAll('.choice-btn'); buttons.forEach(b=>b.disabled=true); answerText.textContent=item.choices[i]; if(i===item.a){ btn.classList.add('correct'); answerBox.classList.add('correct'); score+=10; tipEl.textContent='Nice! '+item.tip; } else { btn.classList.add('wrong'); buttons[item.a].classList.add('correct'); answerBox.classList.add('wrong'); tipEl.textContent='Not quite. Tip: '+item.tip; } scoreEl.textContent=score; nextBtn.style.display='inline-block'; }"
				+ "function updateProgress(){ const pct=Math.round((idx/questions.length)*100); progEl.style.width=pct+'%'; }"
				+ "nextBtn.addEventListener('click', ()=>{ idx++; render(); });"
				+ "function showFinal(){ document.getElementById('game').style.display='none'; finalEl.style.display='block';"
				+ "const greet = (function(){ const h = document.querySelector('h2'); if(!h) return ''; return h.textContent.replace('Welcome, ','').replace(' 👋','').trim(); })();"
				+ "finalEl.innerHTML='<h3>Well done!</h3><p class=\"small-note\">Final score: <strong>'+score+'</strong></p><p class=\"small-note\">'+(function(s){ if(s>=40) return 'Excellent — great knowledge! Try harder questions next time.'; if(s>=20) return 'Good job — a bit more practice and you\\'ll ace it.'; return 'Keep practising — focus on the tips shown after each question.';})(score)+'</p><div style=\"margin-top:12px\"><button class=\"button\" id=\"retry\">Play again</button> <button class=\"button\" id=\"toHome\">Go to homepage</button></div>';"
				+ "document.getElementById('retry').onclick=()=>location.reload();"
				+ "document.getElementById('toHome').onclick=()=>{ const q = greet ? '?user=' + encodeURIComponent(greet) : ''; location.href='/Homepage.html'+q; };"
				+ "setTimeout(()=>{ const q = greet ? '?user=' + encodeURIComponent(greet) : ''; location.href='/Homepage.html'+q; },3000);"
				+ "}"
				+ "render();"
				+ "</script></body></html>";
			byte[] b = resp.getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
			exchange.sendResponseHeaders(200, b.length);
			exchange.getResponseBody().write(b);
			exchange.close();
		});

		// logout
		server.createContext("/logout", exchange -> {
			String session = readSessionCookie(exchange.getRequestHeaders().getFirst("Cookie"));
			if (session != null) sessions.remove(session);
			// expire cookie
			exchange.getResponseHeaders().add("Set-Cookie", "SESSION=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT");
			exchange.getResponseHeaders().set("Location", "/Login.html");
			exchange.sendResponseHeaders(302, -1);
			exchange.close();
		});

		server.setExecutor(null);
		System.out.println("Server running at http://localhost:8000/ — base dir: " + base);
		server.start();
	}

	static void ensureUsersFile(Path usersPath) throws IOException {
		if (!Files.exists(usersPath)) {
			Files.createDirectories(usersPath.getParent());
			String defaultUser = "admin:" + sha256("admin123") + System.lineSeparator();
			Files.write(usersPath, defaultUser.getBytes(StandardCharsets.UTF_8), StandardOpenOption.CREATE_NEW);
		}
	}

	static Map<String,String> loadUsers(Path usersPath) throws IOException {
		Map<String,String> map = new HashMap<>();
		List<String> lines = Files.readAllLines(usersPath, StandardCharsets.UTF_8);
		for (String l : lines) {
			if (l.trim().isEmpty() || !l.contains(":")) continue;
			String[] p = l.split(":", 2);
			map.put(p[0], p[1]);
		}
		return map;
	}

	static String sha256(String s) {
		try {
			MessageDigest md = MessageDigest.getInstance("SHA-256");
			byte[] d = md.digest(s.getBytes(StandardCharsets.UTF_8));
			StringBuilder sb = new StringBuilder();
			for (byte b : d) sb.append(String.format("%02x", b));
			return sb.toString();
		} catch (Exception e) { return ""; }
	}

	static Map<String,String> parseForm(String body) throws UnsupportedEncodingException {
		Map<String,String> m = new HashMap<>();
		for (String part : body.split("&")) {
			String[] kv = part.split("=",2);
			if (kv.length == 2) {
				m.put(URLDecoder.decode(kv[0], "UTF-8"), URLDecoder.decode(kv[1], "UTF-8"));
			}
		}
		return m;
	}

	static String readSessionCookie(String cookieHeader) {
		if (cookieHeader == null) return null;
		for (String c : cookieHeader.split(";")) {
			String[] kv = c.trim().split("=",2);
			if (kv.length==2 && kv[0].equals("SESSION")) return kv[1];
		}
		return null;
	}

	static String guessContentType(String path) {
		String p = path.toLowerCase();
		if (p.endsWith(".html")||p.endsWith(".htm")) return "text/html";
		if (p.endsWith(".css")) return "text/css";
		if (p.endsWith(".js")) return "application/javascript";
		if (p.endsWith(".png")) return "image/png";
		if (p.endsWith(".jpg")||p.endsWith(".jpeg")) return "image/jpeg";
		return "application/octet-stream";
	}

	static String escapeHtml(String s) {
		return s.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace("\"","&quot;");
	}
}