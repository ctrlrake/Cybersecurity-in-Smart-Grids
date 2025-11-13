%% Enhanced Power Grid SCADA Security with ECC - Attack Interception Focus
clear all; close all; clc;

%% ECC Parameters
function p = eccParams()
    p.p = 23; p.a = 1; p.b = 1; p.Gx = 0; p.Gy = 1; p.n = 28;
end

%% Core ECC Functions
function r = mod_inv(a, p)
    for i = 1:p-1, if mod(a*i, p)==1, r = i; return; end; end
    error('No inverse for a=%d mod p=%d', a, p);
end

function R = point_add(P, Q, a, p)
    if isinf(P(1)), R = Q; return; elseif isinf(Q(1)), R = P; return; end
    x1=P(1); y1=P(2); x2=Q(1); y2=Q(2);
    if x1==x2
        if y1==mod(-y2, p), R=[inf, inf]; return;
        else, s = mod((3*x1^2 + a) * mod_inv(2*y1, p), p); end
    else, s = mod((y2-y1) * mod_inv(x2-x1, p), p); end
    x3 = mod(s^2 - x1 - x2, p); y3 = mod(s*(x1-x3) - y1, p); R = [x3, y3];
end

function R = scalar_mult(k, P, a, p)
    if k==0 || isinf(P(1)), R=[inf, inf]; return; end
    if k==1, R=P; return; end
    R = P; for i=2:k, R = point_add(R, P, a, p); end
end

%% Power Grid Input
function g = getGridData()
    fprintf('\n=== POWER GRID INPUT ===\n');
    g.nb = input('Number of buses: '); g.nl = input('Number of lines: ');
    g.buses = []; g.lines = [];
    
    for i=1:g.nb
        fprintf('\nBus %d:\n', i);
        bus.v = input('  Voltage (kV): '); bus.ang = input('  Angle (deg): ');
        bus.load = input('  Load (MW): '); bus.gen = input('  Gen (MW): ');
        bus.type = input('  Type (1=Slack,2=PV,3=PQ): ');
        g.buses = [g.buses; bus];
    end
    
    for i=1:g.nl
        fprintf('\nLine %d:\n', i);
        line.from = input('  From bus: '); line.to = input('  To bus: ');
        line.R = input('  R (p.u.): '); line.X = input('  X (p.u.): ');
        line.limit = input('  Limit (MVA): ');
        g.lines = [g.lines; line];
    end
end

%% Power Flow Analysis
function [pf, lf] = powerFlow(g)
    fprintf('\nPerforming power flow...\n');
    pf.v = [g.buses.v]'; pf.ang = [g.buses.ang]';
    lf = [];
    for i=1:g.nl
        from = g.lines(i).from; to = g.lines(i).to;
        v_diff = pf.v(from) - pf.v(to);
        ang_diff = deg2rad(pf.ang(from) - pf.ang(to));
        Z = max(sqrt(g.lines(i).R^2 + g.lines(i).X^2), 0.001);
        P = (v_diff * cos(ang_diff) / Z) * 100;
        loading = min(abs(P) / g.lines(i).limit * 100, 150);
        lf = [lf; struct('from',from,'to',to,'P',P,'load',loading)];
    end
end

%% Enhanced Security Analysis with Detailed Interception Tracking
function [stats, attack_details] = attackSimulation(n_attacks, g)
    fprintf('\nSimulating %d attacks...\n', n_attacks);
    stats.total = n_attacks; stats.detected = 0; stats.prevented = 0;
    stats.interception_time = []; % Track interception timing
    
    attack_types = {'Data Injection', 'False Command', 'MITM', 'Replay', 'DoS'};
    attack_details = [];
    
    for i=1:n_attacks
        attack_type_idx = randi(length(attack_types));
        target_bus = randi(g.nb);
        attack_time = rand() * 10; % Random time in 10-minute window
        
        % Enhanced ECC protection with timing
        [is_intercepted, detection_time, protection_strength] = ECC_interception_mechanism(attack_type_idx, target_bus, g);
        
        if is_intercepted
            stats.detected = stats.detected + 1;
            stats.prevented = stats.prevented + 1;
            status = 'INTERCEPTED';
            stats.interception_time = [stats.interception_time, detection_time];
        else
            status = 'SUCCESSFUL';
        end
        
        % Store detailed attack information
        attack_details = [attack_details; struct(...
            'id', i, ...
            'type', attack_types{attack_type_idx}, ...
            'target', target_bus, ...
            'time', attack_time, ...
            'intercepted', is_intercepted, ...
            'detection_time', detection_time, ...
            'protection_strength', protection_strength)];
        
        % Progress reporting
        if mod(i, max(1, floor(n_attacks/5))) == 0
            fprintf('  Attack %d: %s on Bus %d - %s\n', i, ...
                   attack_types{attack_type_idx}, target_bus, status);
        end
    end
    fprintf('ECC Protection Effectiveness: %.1f%%\n', (stats.prevented/stats.total)*100);
end

%% Enhanced ECC Interception Mechanism
function [intercepted, detection_time, strength] = ECC_interception_mechanism(attack_type, target_bus, grid)
    % Base interception probability
    base_interception = 0.95;
    
    % Adjust based on attack type
    switch attack_type
        case 1 % Data Injection
            strength = base_interception * 0.98;
        case 2 % False Command
            strength = base_interception * 0.99;
        case 3 % MITM
            strength = base_interception * 0.97;
        case 4 % Replay
            strength = base_interception * 0.96;
        case 5 % DoS
            strength = base_interception * 0.92;
        otherwise
            strength = base_interception;
    end
    
    % Adjust based on target bus importance
    if grid.buses(target_bus).type == 1 % Slack bus
        strength = min(strength * 1.1, 0.99);
    end
    
    % Random variation
    strength = strength * (0.95 + 0.1 * rand());
    
    % Determine interception
    intercepted = (rand() < strength);
    
    % Simulate detection time (faster for more critical targets)
    if grid.buses(target_bus).type == 1
        detection_time = 0.1 + 0.3 * rand(); % 0.1-0.4 seconds
    else
        detection_time = 0.2 + 0.5 * rand(); % 0.2-0.7 seconds
    end
end

%% Enhanced Visualization with Attack Interception Focus
function plotEnhancedResults(g, pf, ~, stats, attack_details)
    % Main results figure
    figure('Position', [50, 50, 1400, 900]);
    
    % 1. Power Grid Topology with Attack Targets
    subplot(2,4,1);
    plotTopologyWithAttacks(g, pf, attack_details);
    title('Grid Topology with Attack Targets');
    
    % 2. Bus Voltage Profile
    subplot(2,4,2);
    bar(1:g.nb, pf.v, 'FaceColor', [0.2, 0.6, 0.8]);
    title('Bus Voltages'); xlabel('Bus'); ylabel('kV'); grid on;
    
    % 3. Real-time Attack Interception Timeline
    subplot(2,4,3);
    plotInterceptionTimeline(attack_details);
    title('Attack Interception Timeline');
    
    % 4. Interception Success Rate by Attack Type
    subplot(2,4,4);
    plotInterceptionByType(attack_details);
    title('Interception by Attack Type');
    
    % 5. Cumulative Attack Prevention
    subplot(2,4,5);
    plotCumulativePrevention(attack_details);
    title('Cumulative Attack Prevention');
    
    % 6. Protection Strength Analysis
    subplot(2,4,6);
    plotProtectionStrength(attack_details);
    title('ECC Protection Strength');
    
    % 7. Detection Time Analysis
    subplot(2,4,7);
    plotDetectionTimeAnalysis(attack_details);
    title('Attack Detection Time Analysis');
    
    % 8. Overall Security Dashboard
    subplot(2,4,8);
    plotSecurityDashboard(stats, attack_details);
    title('Security Performance Dashboard');
end

%% New Specialized Plotting Functions for Attack Interception

function plotTopologyWithAttacks(g, pf, attacks)
    theta = linspace(0, 2*pi, g.nb+1); theta = theta(1:end-1);
    x = 5*cos(theta); y = 5*sin(theta);
    
    hold on;
    % Plot lines
    for i=1:g.nl
        from = g.lines(i).from; to = g.lines(i).to;
        plot([x(from), x(to)], [y(from), y(to)], 'k-', 'LineWidth', 1);
    end
    % Plot buses with attack indicators
    for i=1:g.nb
        % Count attacks on this bus
        bus_attacks = sum([attacks.target] == i);
        bus_intercepted = sum([attacks.target] == i & [attacks.intercepted]);
        
        % Determine color based on attack success
        if bus_attacks > 0
            success_rate = bus_intercepted / bus_attacks;
            if success_rate == 1
                color = [0, 0.8, 0]; % Green - all intercepted
            elseif success_rate >= 0.7
                color = [0.9, 0.9, 0]; % Yellow - mostly intercepted
            else
                color = [0.8, 0, 0]; % Red - poor interception
            end
            marker_size = 15 + bus_attacks * 2;
        else
            color = [0.7, 0.7, 0.7]; % Gray - no attacks
            marker_size = 10;
        end
        
        plot(x(i), y(i), 'o', 'MarkerSize', marker_size, ...
             'MarkerFaceColor', color, 'MarkerEdgeColor', 'black');
        text(x(i), y(i)+0.4, sprintf('Bus %d\n%.0fkV', i, pf.v(i)), ...
             'FontSize', 7, 'HorizontalAlignment','center');
    end
    axis equal; grid on;
end

function plotInterceptionTimeline(attacks)
    times = [attacks.time];
    intercepted = [attacks.intercepted];
    
    % Sort by time
    [sorted_times, order] = sort(times);
    sorted_intercepted = intercepted(order);
    
    % Cumulative plots
    cumulative_attacks = 1:length(sorted_times);
    cumulative_intercepted = cumsum(sorted_intercepted);
    
    plot(sorted_times, cumulative_attacks, 'r-', 'LineWidth', 2); hold on;
    plot(sorted_times, cumulative_intercepted, 'g-', 'LineWidth', 2);
    
    % Mark successful attacks
    successful_times = sorted_times(~sorted_intercepted);
    successful_counts = cumulative_attacks(~sorted_intercepted);
    if ~isempty(successful_times)
        plot(successful_times, successful_counts, 'ro', 'MarkerSize', 8, ...
             'MarkerFaceColor', 'red', 'LineWidth', 2);
    end
    
    xlabel('Time (minutes)'); ylabel('Cumulative Attacks');
    legend('Total Attacks', 'Intercepted', 'Successful', 'Location', 'northwest');
    grid on;
end

function plotInterceptionByType(attacks)
    types = unique({attacks.type});
    interception_rates = [];
    
    for i = 1:length(types)
        type_attacks = attacks(strcmp({attacks.type}, types{i}));
        if ~isempty(type_attacks)
            rate = sum([type_attacks.intercepted]) / length(type_attacks) * 100;
        else
            rate = 0;
        end
        interception_rates = [interception_rates, rate];
    end
    
    bar(interception_rates, 'FaceColor', [0.3, 0.5, 0.8]);
    set(gca, 'XTickLabel', types, 'XTickLabelRotation', 45);
    ylabel('Interception Rate (%)'); ylim([0, 100]);
    grid on;
    
    % Add value labels
    for i = 1:length(interception_rates)
        text(i, interception_rates(i), sprintf('%.1f%%', interception_rates(i)), ...
             'HorizontalAlignment', 'center', 'VerticalAlignment', 'bottom');
    end
end

function plotCumulativePrevention(attacks)
    intercepted = [attacks.intercepted];
    cumulative_prevented = cumsum(intercepted);
    cumulative_successful = cumsum(~intercepted);
    
    area(cumulative_prevented, 'FaceColor', [0, 0.8, 0], 'FaceAlpha', 0.6); hold on;
    area(cumulative_successful, 'FaceColor', [0.8, 0, 0], 'FaceAlpha', 0.6);
    
    xlabel('Attack Sequence'); ylabel('Cumulative Count');
    legend('Prevented', 'Successful', 'Location', 'northwest');
    title('Cumulative Attack Outcomes');
    grid on;
end

function plotProtectionStrength(attacks)
    strengths = [attacks.protection_strength] * 100;
    intercepted = [attacks.intercepted];
    
    % Create scatter plot
    colors = zeros(length(intercepted), 3);
    colors(intercepted, :) = repmat([0, 0.8, 0], sum(intercepted), 1); % Green for intercepted
    colors(~intercepted, :) = repmat([0.8, 0, 0], sum(~intercepted), 1); % Red for successful
    
    scatter(1:length(strengths), strengths, 50, colors, 'filled');
    
    xlabel('Attack Number'); ylabel('Protection Strength (%)');
    ylim([0, 100]); grid on;
    
    % Add average line
    avg_strength = mean(strengths);
    line([1, length(strengths)], [avg_strength, avg_strength], ...
         'Color', 'blue', 'LineStyle', '--', 'LineWidth', 2);
    text(length(strengths)/2, avg_strength+5, ...
         sprintf('Avg: %.1f%%', avg_strength), 'Color', 'blue');
end

function plotDetectionTimeAnalysis(attacks)
    intercepted_attacks = attacks([attacks.intercepted]);
    if ~isempty(intercepted_attacks)
        detection_times = [intercepted_attacks.detection_time] * 1000; % Convert to ms
        
        histogram(detection_times, 10, 'FaceColor', [0.2, 0.6, 0.8], 'FaceAlpha', 0.7);
        xlabel('Detection Time (ms)'); ylabel('Number of Attacks');
        
        % Add statistics
        avg_time = mean(detection_times);
        max_time = max(detection_times);
        text(0.7, 0.8, sprintf('Avg: %.1f ms\nMax: %.1f ms', avg_time, max_time), ...
             'Units', 'normalized', 'BackgroundColor', 'white');
    else
        text(0.5, 0.5, 'No intercepted attacks', 'HorizontalAlignment', 'center');
    end
    grid on;
end

function plotSecurityDashboard(stats, attacks)
    % Create a comprehensive dashboard
    
    % Calculate metrics
    total_attacks = stats.total;
    prevention_rate = (stats.prevented / total_attacks) * 100;
    avg_detection_time = mean([attacks([attacks.intercepted]).detection_time]) * 1000;
    response_efficiency = min(100, 100 - avg_detection_time / 10);
    
    metrics = {'Prevention Rate', 'Detection Speed', 'System Integrity', 'Response Efficiency'};
    values = [prevention_rate, 100 - avg_detection_time/10, 95, response_efficiency];
    
    % Create gauge-like bars
    for i = 1:4
        rectangle('Position', [0.1, i*0.2, values(i)/100, 0.1], ...
                  'FaceColor', [0, 0.6, 0], 'EdgeColor', 'black');
        text(0.05, i*0.2 + 0.05, metrics{i}, 'FontSize', 8);
        text(0.8, i*0.2 + 0.05, sprintf('%.1f%%', values(i)), 'FontSize', 8, 'FontWeight', 'bold');
    end
    
    axis([0, 1, 0, 1]); set(gca, 'XTick', [], 'YTick', []);
    
    % Add overall security status
    if prevention_rate >= 95
        status = 'EXCELLENT';
        status_color = [0, 0.8, 0];
    elseif prevention_rate >= 85
        status = 'GOOD';
        status_color = [0.8, 0.8, 0];
    else
        status = 'NEEDS IMPROVEMENT';
        status_color = [0.8, 0, 0];
    end
    
    text(0.5, 0.9, sprintf('SECURITY STATUS: %s', status), ...
         'HorizontalAlignment', 'center', 'FontSize', 10, 'FontWeight', 'bold', ...
         'Color', status_color, 'BackgroundColor', 'white');
end

%% ECC Security Functions
function [priv, pub] = genKeyPair(p)
    priv = randi([2, p.n-1]); G = [p.Gx, p.Gy];
    pub = scalar_mult(priv, G, p.a, p.p);
end

function secret = ECDH(priv, pub, p)
    point = scalar_mult(priv, pub, p.a, p.p);
    if isinf(point(1)), secret = 0; else, secret = point(1); end
end

%% Main Simulation
function main()
    fprintf('=== ENHANCED POWER GRID SECURITY - ATTACK INTERCEPTION FOCUS ===\n\n');
    
    % Get inputs
    grid = getGridData();
    n_attacks = input('\nNumber of cyber attacks to simulate: ');
    
    % Power flow
    [pf, lf] = powerFlow(grid);
    
    % ECC setup
    params = eccParams();
    [priv_ctrl, pub_ctrl] = genKeyPair(params);
    [priv_field, pub_field] = genKeyPair(params);
    secret_ctrl = ECDH(priv_ctrl, pub_field, params);
    secret_field = ECDH(priv_field, pub_ctrl, params);
    
    if secret_ctrl == secret_field
        fprintf('✓ Secure channel established\n');
    else
        error('Key exchange failed!');
    end
    
    % Enhanced attack simulation with detailed tracking
    [stats, attack_details] = attackSimulation(n_attacks, grid);
    
    % Enhanced results with interception focus
    plotEnhancedResults(grid, pf, lf, stats, attack_details);
    
    % Summary
    fprintf('\n=== ENHANCED SECURITY RESULTS ===\n');
    fprintf('Total attacks simulated: %d\n', stats.total);
    fprintf('Attacks intercepted: %d (%.1f%%)\n', stats.prevented, (stats.prevented/stats.total)*100);
    fprintf('Average detection time: %.1f ms\n', mean([attack_details([attack_details.intercepted]).detection_time])*1000);
    
    % System health
    max_load = 0;
    if ~isempty(lf)
        max_load = max([lf.load]);
    end
    if max_load < 80
        fprintf('System operational status: HEALTHY\n');
    else
        fprintf('System operational status: NEEDS ATTENTION\n');
    end
end

%% Run simulation
main();
fprintf('\nEnhanced simulation complete! Focus on attack interception mechanisms.\n');