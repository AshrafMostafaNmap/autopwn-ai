import { StrictMode, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, isAdmin, isStaff, useAuth } from "./auth";
import Layout from "./pages/Layout";
import Login from "./pages/Login";
import { routes } from "./routes";
import "./styles.css";

function Guard({ staff, admin, children }: { staff?: boolean; admin?: boolean; children: ReactNode }) {
  const { session } = useAuth();
  if (!session || session.mustChangePin || session.mustChangePassword) return <Navigate to="/login" replace />;
  if (staff !== undefined && staff !== isStaff(session)) return <Navigate to="/" replace />;
  if (admin && !isAdmin(session)) return <Navigate to="/" replace />;
  return <>{children}</>;
}

function Home() {
  const { session } = useAuth();
  if (!session || session.mustChangePin || session.mustChangePassword) return <Navigate to="/login" replace />;
  return <Navigate to={isStaff(session) ? "/labs" : "/student"} replace />;
}

function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/" element={<Home />} />
      <Route element={<Guard><Layout /></Guard>}>
        {routes.map((r) => (
          <Route key={r.path} path={r.path} element={<Guard staff={r.staff} admin={r.admin}>{r.element}</Guard>} />
        ))}
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <AuthProvider>
      <BrowserRouter>
        <App />
      </BrowserRouter>
    </AuthProvider>
  </StrictMode>,
);
