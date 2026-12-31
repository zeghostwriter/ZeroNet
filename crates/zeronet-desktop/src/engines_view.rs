//! Native egui `Engines` tab exposing `Auto` + 25 visible manual rows + smart options.

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke, StrokeKind};
use zero_engines::{EngineBundleConfig, EngineCategory, EngineId, EngineMeta, SupportTier};

use crate::theme::{alpha, Tokens};

/// State held by `zeronet-desktop` for the `Engines` view.
pub struct EnginesViewState {
    pub bundle: EngineBundleConfig,
    pub category_filter: Option<EngineCategory>,
    pub show_auto_options: bool,
    pub catalog: Vec<EngineMeta>,
}

impl Default for EnginesViewState {
    fn default() -> Self {
        let catalog = EngineId::CONCRETE
            .into_iter()
            .map(EngineId::meta)
            .filter(|m| m.folded_under.is_none())
            .collect();
        Self {
            bundle: EngineBundleConfig::default(),
            category_filter: None,
            show_auto_options: false,
            catalog,
        }
    }
}

impl EnginesViewState {
    pub fn auto_preview(&self) -> String {
        self.bundle
            .auto
            .order
            .iter()
            .filter(|id| self.bundle.auto.included.contains(id))
            .take(4)
            .map(|id| id.meta().title)
            .collect::<Vec<_>>()
            .join(" → ")
    }
}

/// Draw the `Engines` screen (`Auto` hero card, `Auto order & options`, 25 manual rows, `Smart & Tools`).
pub fn draw_engines(ui: &mut egui::Ui, tokens: Tokens, state: &mut EnginesViewState) {
    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.label(RichText::new("Engines").size(24.0).strong().color(tokens.text));
            ui.label(
                RichText::new(
                    "An engine is how ZeroNet gets past filtering. Keep Auto if unsure.",
                )
                .size(13.0)
                .color(tokens.muted),
            );
            ui.add_space(12.0);

            // Auto hero card.
            egui::Frame::new()
                .fill(tokens.surface)
                .stroke(Stroke::new(
                    if state.bundle.auto.enabled { 1.5 } else { 1.0 },
                    if state.bundle.auto.enabled {
                        tokens.accent
                    } else {
                        alpha(tokens.border, 0.8)
                    },
                ))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let radio = if state.bundle.auto.enabled { "●" } else { "○" };
                        if ui
                            .selectable_label(
                                state.bundle.auto.enabled,
                                RichText::new(format!("{radio}  Auto  ·  Recommended"))
                                    .size(15.0)
                                    .strong()
                                    .color(tokens.text),
                            )
                            .clicked()
                        {
                            state.bundle.auto.enabled = true;
                            state.bundle.selected_engine = EngineId::Auto;
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let label = if state.show_auto_options {
                                "Hide options"
                            } else {
                                "Auto order & options"
                            };
                            if ui.button(label).clicked() {
                                state.show_auto_options = !state.show_auto_options;
                            }
                        });
                    });
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!("{} …", state.auto_preview()))
                            .size(12.0)
                            .color(tokens.muted),
                    );
                    if state.show_auto_options {
                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.checkbox(
                                &mut state.bundle.auto.network_memory,
                                "Engine memory per network",
                            );
                            ui.checkbox(
                                &mut state.bundle.auto.smart_race,
                                "Smart Auto: engine race",
                            );
                            ui.checkbox(&mut state.bundle.auto.learn_order, "Learn order");
                            ui.checkbox(&mut state.bundle.auto.auto_reconnect, "Auto-reconnect");
                            ui.checkbox(&mut state.bundle.auto.failover, "Automatic failover");
                            ui.checkbox(
                                &mut state.bundle.auto.exit_rotation,
                                "Automatic exit rotation",
                            );
                        });
                        ui.add_space(6.0);
                        let mut swap: Option<(usize, usize)> = None;
                        for idx in 0..state.bundle.auto.order.len().min(10) {
                            let id = state.bundle.auto.order[idx];
                            let mut included = state.bundle.auto.included.contains(&id);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("{:>2}.", idx + 1))
                                        .monospace()
                                        .color(tokens.muted),
                                );
                                if ui.checkbox(&mut included, id.meta().title).changed() {
                                    if included {
                                        state.bundle.auto.included.insert(id);
                                    } else {
                                        state.bundle.auto.included.remove(&id);
                                    }
                                }
                                if idx > 0 && ui.small_button("↑").clicked() {
                                    swap = Some((idx, idx - 1));
                                }
                                if idx + 1 < state.bundle.auto.order.len()
                                    && ui.small_button("↓").clicked()
                                {
                                    swap = Some((idx, idx + 1));
                                }
                            });
                        }
                        if let Some((a, b)) = swap {
                            state.bundle.auto.order.swap(a, b);
                        }
                    }
                });

            ui.add_space(12.0);

            // Category filter strip.
            ui.horizontal_wrapped(|ui| {
                if ui
                    .selectable_label(state.category_filter.is_none(), "All")
                    .clicked()
                {
                    state.category_filter = None;
                }
                for (cat, label) in [
                    (EngineCategory::Builtin, "Built-in"),
                    (EngineCategory::Config, "Config"),
                    (EngineCategory::Stealth, "Stealth"),
                    (EngineCategory::Relay, "Relay"),
                    (EngineCategory::Pool, "Pool"),
                ] {
                    if ui
                        .selectable_label(state.category_filter == Some(cat), label)
                        .clicked()
                    {
                        state.category_filter = Some(cat);
                    }
                }
            });

            ui.add_space(8.0);
            ui.label(
                RichText::new("Manual selection")
                    .size(13.0)
                    .strong()
                    .color(tokens.muted),
            );
            ui.add_space(4.0);

            // 25 visible manual rows.
            egui::Frame::new()
                .fill(tokens.surface)
                .stroke(Stroke::new(1.0, alpha(tokens.border, 0.72)))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    for meta in state
                        .catalog
                        .iter()
                        .filter(|m| state.category_filter.is_none_or(|c| m.category == c))
                    {
                        let selected =
                            !state.bundle.auto.enabled && state.bundle.selected_engine == meta.id;
                        let radio = if selected { "●" } else { "○" };
                        let resp = ui
                            .horizontal(|ui| {
                                let clicked = ui
                                    .selectable_label(
                                        selected,
                                        RichText::new(format!("{radio}  {}", meta.title))
                                            .size(14.0)
                                            .strong()
                                            .color(tokens.text),
                                    )
                                    .clicked();
                                if meta.support_tier == SupportTier::BridgeAdapter {
                                    egui::Frame::new()
                                        .fill(alpha(Color32::from_rgb(230, 170, 50), 0.16))
                                        .corner_radius(CornerRadius::same(6))
                                        .stroke(Stroke::new(
                                            1.0,
                                            alpha(Color32::from_rgb(230, 170, 50), 0.45),
                                        ))
                                        .inner_margin(Margin::symmetric(6, 2))
                                        .show(ui, |ui| {
                                            ui.label(
                                                RichText::new("Bridge")
                                                    .size(11.0)
                                                    .color(Color32::from_rgb(245, 195, 80)),
                                            );
                                        });
                                }
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            RichText::new(meta.subtitle)
                                                .size(12.0)
                                                .color(tokens.muted),
                                        );
                                    },
                                );
                                clicked
                            })
                            .inner;
                        if resp {
                            state.bundle.auto.enabled = false;
                            state.bundle.selected_engine = meta.id;
                        }
                        let _ = StrokeKind::Inside;
                    }
                });

            ui.add_space(12.0);
            ui.label(
                RichText::new("Smart & Tools")
                    .size(13.0)
                    .strong()
                    .color(tokens.muted),
            );
            ui.add_space(4.0);
            egui::Frame::new()
                .fill(tokens.surface)
                .stroke(Stroke::new(1.0, alpha(tokens.border, 0.72)))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new("Flux  ·  Smart route racing and per-network route memory")
                            .size(13.0)
                            .color(tokens.text),
                    );
                    ui.label(
                        RichText::new("Clean IP scanner  ·  Find fast edge endpoints")
                            .size(13.0)
                            .color(tokens.text),
                    );
                    ui.label(
                        RichText::new(format!(
                            "Game DNS  ·  Local UDP proxy on port {}",
                            state.bundle.game_dns_port
                        ))
                        .size(13.0)
                        .color(tokens.text),
                    );
                });
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_engines_state_has_25_visible_manual_rows() {
        let mut st = EnginesViewState::default();
        assert_eq!(st.catalog.len(), 25);
        assert!(st.bundle.auto.enabled);
        assert!(!st.auto_preview().is_empty());
        st.bundle.auto.enabled = false;
        st.bundle.selected_engine = EngineId::MasqueEdge;
        assert_eq!(st.bundle.selected_engine, EngineId::MasqueEdge);
    }
}
