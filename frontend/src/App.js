import "@/App.css";
import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import { Toaster } from "@/components/ui/sonner";
import AuthGate from "@/components/layout/AuthGate";
import Shell from "@/components/layout/Shell";
import LoginPage from "@/pages/LoginPage";
import PolicyPage from "@/pages/PolicyPage";
import CustomRulesPage from "@/pages/CustomRulesPage";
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
  return <AuthGate><Shell /></AuthGate>;
}

function App() {
  return (
    <div className="App dark">
      <BrowserRouter>
          <Routes>
            <Route path="/sign-in" element={<LoginPage />} />
            <Route path="/" element={<Protected />}>
              <Route index element={<FeedPage />} />
              <Route path="events/:id" element={<EventPage />} />
              <Route path="attackers" element={<AttackersPage />} />
              <Route path="modules" element={<ModulesPage />} />
              <Route path="policy" element={<PolicyPage />} />
              <Route path="custom-rules" element={<CustomRulesPage />} />
              <Route path="honeypots" element={<HoneypotsPage />} />
              <Route path="playground" element={<PlaygroundPage />} />
              <Route path="sites" element={<SitesPage />} />
              <Route path="stats" element={<StatsPage />} />
              <Route path="integrations" element={<IntegrationsPage />} />
              <Route path="guide" element={<GuidePage />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Route>
          </Routes>
      </BrowserRouter>
      <Toaster theme="dark" position="bottom-right" />
    </div>
  );
}

export default App;
