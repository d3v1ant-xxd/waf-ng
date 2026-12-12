import "@/App.css";
import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import { Show, SignIn, SignUp } from "@clerk/react";
import { Toaster } from "@/components/ui/sonner";
import ClerkAuthProvider from "@/components/auth/ClerkAuthProvider";
import OwnerGate from "@/components/layout/OwnerGate";
import Shell from "@/components/layout/Shell";
import AuthLayout from "@/components/layout/AuthLayout";
import FeedPage from "@/pages/FeedPage";
import AttackersPage from "@/pages/AttackersPage";
import ModulesPage from "@/pages/ModulesPage";
import HoneypotsPage from "@/pages/HoneypotsPage";
import PlaygroundPage from "@/pages/PlaygroundPage";
import SitesPage from "@/pages/SitesPage";
import StatsPage from "@/pages/StatsPage";
import IntegrationsPage from "@/pages/IntegrationsPage";
import GuidePage from "@/pages/GuidePage";
import EventPage from "@/pages/EventPage";

function Protected() {
  return (
    <>
      <Show when="signed-in"><OwnerGate><Shell /></OwnerGate></Show>
      <Show when="signed-out"><Navigate to="/sign-in" replace /></Show>
    </>
  );
}

function App() {
  return (
    <div className="App dark">
      <BrowserRouter>
        <ClerkAuthProvider>
          <Routes>
            <Route path="/sign-in/*" element={<AuthLayout><SignIn routing="path" path="/sign-in" signUpUrl="/sign-up" withSignUp /></AuthLayout>} />
            <Route path="/sign-up/*" element={<AuthLayout><SignUp routing="path" path="/sign-up" signInUrl="/sign-in" /></AuthLayout>} />
            <Route path="/" element={<Protected />}>
              <Route index element={<FeedPage />} />
              <Route path="events/:id" element={<EventPage />} />
              <Route path="attackers" element={<AttackersPage />} />
              <Route path="modules" element={<ModulesPage />} />
              <Route path="honeypots" element={<HoneypotsPage />} />
              <Route path="playground" element={<PlaygroundPage />} />
              <Route path="sites" element={<SitesPage />} />
              <Route path="stats" element={<StatsPage />} />
              <Route path="integrations" element={<IntegrationsPage />} />
              <Route path="guide" element={<GuidePage />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Route>
          </Routes>
        </ClerkAuthProvider>
      </BrowserRouter>
      <Toaster theme="dark" position="bottom-right" />
    </div>
  );
}

export default App;
